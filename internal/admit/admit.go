// Package admit is a Kubernetes validating admission webhook for the control
// plane layer: it refuses a Pod unless it will run in its own confidential VM,
// runs only digest-pinned images, and carries an initdata document whose hash
// was published to the transparency log.
//
// This checks what is *deployed*, not what *ran*: the operator can still lie
// to the kubelet. Its job is to make the run-time check (the key broker, the
// gate, receipts) see the same measurement it approved, and to fail early
// instead of at the first secret request. The measurement both sides use is
// sha256 of the initdata annotation's exact bytes — under CoCo that digest is
// bound into the hardware report (HOSTDATA on SEV-SNP, MRCONFIGID on TDX), so
// a real quote.Verifier maps it to quote.Body.MRImage.
//
// No client-go dependency: the AdmissionReview types below are the subset of
// admission.k8s.io/v1 and core/v1 this check reads.
package admit

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"

	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
)

// DefaultInitDataAnnotation is the annotation Confidential Containers reads
// initdata from. Check it against your CoCo release.
const DefaultInitDataAnnotation = "io.katacontainers.config.hypervisor.cc_init_data"

// Reasons, alongside policy.UnknownMeasurement.
const (
	NotConfidential policy.Reason = "not_confidential_runtime"
	ImageNotPinned  policy.Reason = "image_not_pinned"
	NoInitData      policy.Reason = "no_initdata"
	BadRequest      policy.Reason = "bad_request"
)

type Config struct {
	RuntimeClasses     []string         // e.g. kata-qemu-snp, kata-qemu-tdx
	InitDataAnnotation string           // default DefaultInitDataAnnotation
	Allow              policy.Allowlist // published measurements (tlog.Allowlist)
	OnDecision         func(Decision)   // optional audit hook
}

type Decision struct {
	Namespace, Name string
	MRImage         string
	Reason          policy.Reason // policy.OK when admitted
	Detail          string
}

// --- the subset of Kubernetes types we read ---

type Pod struct {
	Metadata struct {
		Name         string            `json:"name"`
		GenerateName string            `json:"generateName"`
		Namespace    string            `json:"namespace"`
		Annotations  map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		RuntimeClassName    *string     `json:"runtimeClassName"`
		Containers          []Container `json:"containers"`
		InitContainers      []Container `json:"initContainers"`
		EphemeralContainers []Container `json:"ephemeralContainers"`
	} `json:"spec"`
}

type Container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

type Review struct {
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	Request    *Request  `json:"request,omitempty"`
	Response   *Response `json:"response,omitempty"`
}

type Request struct {
	UID       string                `json:"uid"`
	Kind      struct{ Kind string } `json:"kind"`
	Namespace string                `json:"namespace"`
	Operation string                `json:"operation"`
	Object    json.RawMessage       `json:"object"`
}

type Response struct {
	UID     string  `json:"uid"`
	Allowed bool    `json:"allowed"`
	Status  *Status `json:"status,omitempty"`
}

type Status struct {
	Code    int    `json:"code"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

var pinned = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// Check decides one Pod.
func (c Config) Check(p Pod) Decision {
	d := Decision{Namespace: p.Metadata.Namespace, Name: p.Metadata.Name}
	if d.Name == "" {
		d.Name = p.Metadata.GenerateName + "*"
	}
	rc := ""
	if p.Spec.RuntimeClassName != nil {
		rc = *p.Spec.RuntimeClassName
	}
	if !slices.Contains(c.RuntimeClasses, rc) {
		return c.deny(d, NotConfidential, "runtimeClassName %q is not one of %v: the pod would share a node kernel with other tenants", rc, c.RuntimeClasses)
	}
	for _, group := range [][]Container{p.Spec.InitContainers, p.Spec.Containers, p.Spec.EphemeralContainers} {
		for _, ct := range group {
			if !pinned.MatchString(ct.Image) {
				return c.deny(d, ImageNotPinned, "container %q image %q is not pinned by @sha256 digest", ct.Name, ct.Image)
			}
		}
	}
	ann := c.InitDataAnnotation
	if ann == "" {
		ann = DefaultInitDataAnnotation
	}
	init, ok := p.Metadata.Annotations[ann]
	if !ok || init == "" {
		return c.deny(d, NoInitData, "annotation %s missing: nothing for the hardware report to measure", ann)
	}
	d.MRImage = quote.HashHex([]byte(init))
	if c.Allow == nil || !c.Allow.Allowed(d.MRImage) {
		return c.deny(d, policy.UnknownMeasurement, "initdata hash %.12s… is not published in the transparency log", d.MRImage)
	}
	d.Reason = policy.OK
	c.emit(d)
	return d
}

func (c Config) deny(d Decision, r policy.Reason, f string, a ...any) Decision {
	d.Reason, d.Detail = r, fmt.Sprintf(f, a...)
	c.emit(d)
	return d
}

func (c Config) emit(d Decision) {
	if c.OnDecision != nil {
		c.OnDecision(d)
	}
}

// Handler serves POST / with an AdmissionReview. Non-Pod objects and
// non-CREATE/UPDATE operations are allowed; scope the webhook with its rules.
func (c Config) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST an AdmissionReview", http.StatusMethodNotAllowed)
			return
		}
		var in Review
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&in); err != nil || in.Request == nil {
			http.Error(w, "bad AdmissionReview", http.StatusBadRequest)
			return
		}
		resp := &Response{UID: in.Request.UID, Allowed: true}
		if in.Request.Kind.Kind == "Pod" && (in.Request.Operation == "CREATE" || in.Request.Operation == "UPDATE") {
			var p Pod
			var d Decision
			if err := json.Unmarshal(in.Request.Object, &p); err != nil {
				d = c.deny(Decision{}, BadRequest, "decode pod: %v", err)
			} else {
				if p.Metadata.Namespace == "" {
					p.Metadata.Namespace = in.Request.Namespace
				}
				d = c.Check(p)
			}
			if d.Reason != policy.OK {
				resp.Allowed = false
				resp.Status = &Status{Code: http.StatusForbidden, Reason: string(d.Reason), Message: "attestd: " + string(d.Reason) + ": " + d.Detail}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Review{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview", Response: resp})
	})
}
