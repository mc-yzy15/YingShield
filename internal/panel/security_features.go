package panel

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/modpkg"
	"github.com/mc-yzy15/YingShield/internal/modstate"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
)

type SignedModuleManager interface {
	ModuleStatus() SignedModulesView
	ImportModule(pack, policy io.Reader) error
	ChangeModule(action, target string) error
}

type revocationImporter interface {
	ImportRevocation(io.Reader) error
}

type SignedModulesView struct {
	modstate.Status
	Running  []modstate.Release
	Writable bool
	Problem  string
}

func (view SignedModulesView) RevokedIntermediate(ref modtrust.CertificateRef) bool {
	return slices.ContainsFunc(view.RevokedCertificates, func(revoked modtrust.CertificateRef) bool {
		return ref.Identity == revoked.Identity || ref.DER == revoked.DER
	})
}

func (view SignedModulesView) Installed() []installedModule {
	rows := make([]installedModule, 0, len(view.Staged))
	for _, release := range view.Staged {
		rows = append(rows, installedModule{release, slices.Contains(view.Active, release), view.RevokedReleases[release.Exact()]})
	}
	return rows
}

type installedModule struct {
	modstate.Release
	Selected, Revoked bool
}

type DecoyManager interface {
	DecoyStatus() DecoysView
	DecoyOverrides() bool
	ChangeDecoy(DecoyChange) error
}

type DecoysView struct {
	Wired, Writable, CanaryReady, ReceiverWritable bool
	Overrides                                      bool
	ReceiverHost                                   string
	Hosts                                          []DecoyHostView
}

type DecoyHostView struct {
	Zone, Host                                string
	Mode                                      decoy.Mode
	Preset                                    decoy.Preset
	Entries                                   []decoy.Entry
	Batches                                   []decoy.BatchStatus
	Events                                    []Event
	RouteStatus, ReceiverStatus, ReceiverPath string
	ReceiverConfiguredPath                    string
	ReceiverEnabled, TLSTerminated            bool
}

func (view DecoyHostView) EntrySlots() []decoy.Entry {
	if len(view.Entries) >= 8 {
		return view.Entries
	}
	return append(slices.Clone(view.Entries), decoy.Entry{})
}

func (view DecoyHostView) CanaryTemplates() []string {
	var templates []string
	for _, entry := range view.Entries {
		if entry.Kind == decoy.CanaryKind && !slices.Contains(templates, entry.TemplateID) {
			templates = append(templates, entry.TemplateID)
		}
	}
	return templates
}

type DecoyChange struct {
	Action        string        `json:"action"`
	Zone          string        `json:"zone"`
	Host          string        `json:"host"`
	Confirmed     bool          `json:"confirmed"`
	Mode          decoy.Mode    `json:"mode"`
	Preset        decoy.Preset  `json:"preset"`
	Entries       []decoy.Entry `json:"entries"`
	Template      string        `json:"template"`
	Batch         string        `json:"batch"`
	Enabled       bool          `json:"enabled"`
	Path          string        `json:"path"`
	Port          *int          `json:"port"`
	Exposure      *string       `json:"exposure"`
	TLSTerminated bool          `json:"tls_terminated"`
}

type FeatureError string

func (code FeatureError) Error() string { return string(code) }

const (
	FeatureReadOnly    FeatureError = "READ_ONLY"
	FeatureUnavailable FeatureError = "STATE_UNAVAILABLE"
	FeatureNotFound    FeatureError = "HOST_OR_BATCH_NOT_FOUND"
	FeatureInvalid     FeatureError = "INVALID_DECOY_CONFIG"
	FeaturePending     FeatureError = "MODULE_RELOAD_PENDING"
	FeatureStale       FeatureError = "STALE_VIEW"
)

var featureMessages = map[error]string{
	modtrust.SignatureMissing:      "缺少模块签名。请选择受支持的签名包。",
	modtrust.SignatureInvalid:      "签名校验未通过。请重新获取制品和策略。",
	modtrust.SignerUntrusted:       "签名者不受信任；请检查实例信任锚和签名策略。",
	modtrust.ContentMismatch:       "制品、签名策略或本地状态无法验证。",
	modtrust.CertExpired:           "签名证书不在有效期内。",
	modtrust.TrustStale:            "缺少有效的信任策略快照，请提供当前签名策略。",
	modtrust.ClockUntrusted:        "时钟不可信，请校准实例时钟。",
	modtrust.Revoked:               "签名者或发行版已吊销。",
	modtrust.DowngradeDenied:       "拒绝回退发行序号、策略序号或吊销 epoch。",
	modtrust.Incompatible:          "操作与当前宿主、安装状态或作用域不兼容。",
	modtrust.DependencyUnsatisfied: "未满足模块依赖。",
	modtrust.EntitlementRequired:   "当前实例没有所需的模块使用权。",
	modtrust.PackageLimitExceeded:  "上传或模块状态超过容量限制。",
	decoy.ErrCanaryCapacity:        "Canary 批次达到上限；请等待过期批次清理后再试。",
	FeatureReadOnly:                "未接入可写状态，此操作不可用。",
	FeatureUnavailable:             "无法访问或更新本地状态，请检查实例日志。",
	FeatureNotFound:                "指定的 Zone、主机名或所属批次不存在。",
	FeatureInvalid:                 "请检查模式、精确路径、模板、接收器归属和 HTTPS 配置；活动 Canary 需要已开启的接收器。",
	FeaturePending:                 "运行活动集与已保存状态不同；外部模块已停用或未加载。请检查日志后重读配置或重启。",
	FeatureStale:                   "运行配置已切换，请刷新面板后重新确认。",
}

func FeatureProblem(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, decoy.ErrConflict) {
		return "ROUTE_CONFLICT：真实路由或端点清单已占用该路径；原配置保持生效。"
	}
	if errors.Is(err, decoy.ErrCanaryCapacity) {
		return "CANARY_CAPACITY：" + featureMessages[decoy.ErrCanaryCapacity]
	}
	for code, message := range featureMessages {
		if errors.Is(err, code) {
			return code.Error() + "：" + message
		}
	}
	return string(FeatureUnavailable) + "：" + featureMessages[FeatureUnavailable]
}

func (h *handler) signedModulesView() SignedModulesView {
	if h.deps.SignedModules == nil {
		return SignedModulesView{Status: modstate.Status{Trust: modtrust.Unwired}}
	}
	view := h.deps.SignedModules.ModuleStatus()
	if view.Trust != modtrust.Wired {
		return SignedModulesView{Status: modstate.Status{Trust: modtrust.Unwired}}
	}
	return view
}

func (h *handler) decoysView() DecoysView {
	if h.deps.Decoys == nil {
		return DecoysView{}
	}
	view := h.deps.Decoys.DecoyStatus()
	for index := range view.Hosts {
		for row := range view.Hosts[index].Events {
			view.Hosts[index].Events[row] = sanitizeEvent(view.Hosts[index].Events[row])
		}
	}
	return view
}

func featureReply(w http.ResponseWriter, status int, code, message string) {
	key := "message"
	if status >= 400 {
		key = "error"
	}
	writeJSON(w, status, map[string]string{"code": code, key: message})
}

func replyFeatureError(w http.ResponseWriter, err error) {
	status := http.StatusUnprocessableEntity
	switch {
	case errors.Is(err, modtrust.PackageLimitExceeded):
		status = http.StatusRequestEntityTooLarge
	case errors.Is(err, decoy.ErrConflict), errors.Is(err, FeatureStale):
		status = http.StatusConflict
	case errors.Is(err, FeatureReadOnly), errors.Is(err, FeatureUnavailable), errors.Is(err, FeaturePending):
		status = http.StatusServiceUnavailable
	case errors.Is(err, FeatureNotFound):
		status = http.StatusNotFound
	}
	code, _, _ := strings.Cut(FeatureProblem(err), "：")
	featureReply(w, status, code, FeatureProblem(err))
}

func (h *handler) allowModuleMutation(w http.ResponseWriter, r *http.Request) bool {
	if !h.allowMutation(w, r) {
		return false
	}
	view := h.signedModulesView()
	if view.Trust == modtrust.Unwired {
		featureReply(w, http.StatusServiceUnavailable, "SIGNER_UNTRUSTED", "SIGNER_UNTRUSTED：信任锚未注入，外部模块拒绝。")
		return false
	}
	if !view.Writable {
		replyFeatureError(w, FeatureReadOnly)
		return false
	}
	return true
}

func decodeFeatureMutation(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil || decoder.Decode(new(any)) != io.EOF {
		featureReply(w, http.StatusBadRequest, "INVALID_REQUEST", "INVALID_REQUEST：请求格式错误或超过大小限制。")
		return false
	}
	return true
}

func confirmFeature(w http.ResponseWriter, required, confirmed bool) bool {
	if !required || confirmed {
		return true
	}
	featureReply(w, http.StatusBadRequest, "CONFIRMATION_REQUIRED", "CONFIRMATION_REQUIRED：此操作需要二次确认。")
	return false
}

func (h *handler) apiModuleChange(w http.ResponseWriter, r *http.Request) {
	if !h.allowModuleMutation(w, r) {
		return
	}
	var change struct {
		Action    string `json:"action"`
		Target    string `json:"target"`
		Confirmed bool   `json:"confirmed"`
	}
	if !decodeFeatureMutation(w, r, &change) {
		return
	}
	switch change.Action {
	case "activate", "rollback", "remove":
	default:
		replyFeatureError(w, modtrust.Incompatible)
		return
	}
	if !confirmFeature(w, true, change.Confirmed) {
		return
	}
	if err := h.deps.SignedModules.ChangeModule(change.Action, change.Target); err != nil {
		replyFeatureError(w, err)
		return
	}
	featureReply(w, http.StatusOK, "OK", "模块变更已生效。")
}

func (h *handler) apiDecoyChange(w http.ResponseWriter, r *http.Request) {
	if !h.allowMutation(w, r) {
		return
	}
	if h.deps.Decoys == nil {
		replyFeatureError(w, FeatureReadOnly)
		return
	}
	var change DecoyChange
	var target any = &change
	if !h.deps.Decoys.DecoyOverrides() {
		target = &struct {
			*DecoyChange
			Entries       json.RawMessage `json:"entries"`
			Path          json.RawMessage `json:"path"`
			Port          json.RawMessage `json:"port"`
			Exposure      json.RawMessage `json:"exposure"`
			TLSTerminated json.RawMessage `json:"tls_terminated"`
		}{DecoyChange: &change}
	}
	if !decodeFeatureMutation(w, r, target) {
		return
	}
	message := "变更已生效。"
	var required bool
	switch change.Action {
	case "configure":
		if change.Mode != decoy.Off && change.Mode != decoy.Observe && change.Mode != decoy.Active {
			replyFeatureError(w, FeatureInvalid)
			return
		}
		required = change.Mode == decoy.Active
		if required {
			message = "真实路由与端点清单冲突校验通过；诱饵已激活。"
		}
	case "receiver":
		required = change.Enabled
		if required {
			message = "真实路由与端点清单冲突校验通过；接收器已开启。"
		}
	case "rotate", "revoke":
		required = true
	default:
		replyFeatureError(w, FeatureInvalid)
		return
	}
	if !confirmFeature(w, required, change.Confirmed) {
		return
	}
	if err := h.deps.Decoys.ChangeDecoy(change); err != nil {
		replyFeatureError(w, err)
		return
	}
	featureReply(w, http.StatusOK, "OK", message)
}

func (h *handler) apiModuleImport(w http.ResponseWriter, r *http.Request) {
	if !h.allowModuleMutation(w, r) {
		return
	}
	if !h.importMu.TryLock() {
		featureReply(w, http.StatusConflict, "IMPORT_BUSY", "IMPORT_BUSY：另一项导入正在进行。")
		return
	}
	defer h.importMu.Unlock()
	if err := receiveModuleUpload(w, r, h.deps.SignedModules.ImportModule); err != nil {
		replyFeatureError(w, err)
		return
	}
	featureReply(w, http.StatusOK, "OK", "签名校验通过，模块已暂存；导入不激活新模块。")
}

func (h *handler) apiRevocationImport(w http.ResponseWriter, r *http.Request) {
	if !h.allowModuleMutation(w, r) || !confirmFeature(w, true, r.Header.Get("X-YingShield-Confirm-Revocation") == "yes") {
		return
	}
	manager, ok := h.deps.SignedModules.(revocationImporter)
	if !ok {
		replyFeatureError(w, FeatureUnavailable)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		featureReply(w, http.StatusUnsupportedMediaType, "CONTENT_MISMATCH", "请上传 JSON 签名吊销包。")
		return
	}
	if r.ContentLength > modtrust.MaxRevocationFile {
		replyFeatureError(w, modtrust.PackageLimitExceeded)
		return
	}
	if !h.importMu.TryLock() {
		featureReply(w, http.StatusConflict, "IMPORT_BUSY", "IMPORT_BUSY：另一项导入正在进行。")
		return
	}
	defer h.importMu.Unlock()
	if err := manager.ImportRevocation(http.MaxBytesReader(w, r.Body, modtrust.MaxRevocationFile+1)); err != nil {
		replyFeatureError(w, err)
		return
	}
	featureReply(w, http.StatusOK, "OK", "根签吊销已永久生效；受影响的外部模块已停用。")
}

func receiveModuleUpload(w http.ResponseWriter, r *http.Request, accept func(io.Reader, io.Reader) error) error {
	const total = modpkg.MaxCompressed + modstate.MaxPolicyFile + 64<<10
	if r.ContentLength > total {
		return modtrust.PackageLimitExceeded
	}
	r.Body = http.MaxBytesReader(w, r.Body, total)
	multipart, err := r.MultipartReader()
	if err != nil {
		return modtrust.ContentMismatch
	}
	files := make(map[string]*os.File, 2)
	defer func() {
		for _, file := range files {
			file.Close()
			os.Remove(file.Name())
		}
	}()
	for {
		part, err := multipart.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return uploadError(err)
		}
		name := part.FormName()
		var limit int64
		switch name {
		case "package":
			if !strings.HasSuffix(strings.ToLower(part.FileName()), ".ysmod") {
				return modtrust.ContentMismatch
			}
			limit = modpkg.MaxCompressed
		case "policy":
			limit = modstate.MaxPolicyFile
		default:
			return modtrust.ContentMismatch
		}
		if files[name] != nil || part.FileName() == "" {
			return modtrust.ContentMismatch
		}
		file, err := os.CreateTemp("", "yingshield-module-*")
		if err != nil {
			return FeatureUnavailable
		}
		files[name] = file
		size, err := io.Copy(file, io.LimitReader(part, limit+1))
		if size > limit {
			return modtrust.PackageLimitExceeded
		}
		if err != nil {
			return uploadError(err)
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return FeatureUnavailable
		}
	}
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		return uploadError(err)
	}
	if files["package"] == nil {
		return modtrust.SignatureMissing
	}
	var policy io.Reader
	if file := files["policy"]; file != nil {
		policy = file
	}
	return accept(files["package"], policy)
}

func uploadError(err error) error {
	var limit *http.MaxBytesError
	if errors.As(err, &limit) {
		return modtrust.PackageLimitExceeded
	}
	return modtrust.ContentMismatch
}
