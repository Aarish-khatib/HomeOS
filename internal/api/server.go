package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"homeos/internal/appaccess"
	"homeos/internal/assistant"
	"homeos/internal/atlas/aircraft"
	"homeos/internal/atlas/disasters"
	"homeos/internal/atlas/earthquakes"
	"homeos/internal/atlas/fires"
	"homeos/internal/auth"
	"homeos/internal/authz"
	"homeos/internal/camera/frigate"
	"homeos/internal/catalog"
	"homeos/internal/homeassistant"
	"homeos/internal/hostrpc"
	"homeos/internal/jobs"
	"homeos/internal/logredact"
	"homeos/internal/manifest"
	mealietransfer "homeos/internal/mealie"
	"homeos/internal/memostransfer"
	"homeos/internal/minecraft/hearthside"
	"homeos/internal/minecraft/packstore"
	"homeos/internal/minecraft/profile"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/navidrometransfer"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
	"homeos/internal/voice/wyoming"
)

const (
	sessionCookieName = "__Host-homeos_session"
	csrfCookieName    = "__Host-homeos_csrf"
	stateCookieName   = "__Host-homeos_oidc_state"
	maxAPIRequest     = 2 << 20
)

var deviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type bootstrapAttempt struct {
	tokenHash string
	device    store.Device
	expiresAt time.Time
}

type recoveryAttempt struct {
	tokenHash string
	device    store.Device
	expiresAt time.Time
}

type Repository interface {
	ListApps(context.Context) ([]store.App, error)
	GetApp(context.Context, string) (store.App, error)
	CreateAppBackupJob(context.Context, store.Job, store.AuditEvent) (store.Job, bool, error)
	ListAppBackups(context.Context, string, int) ([]store.AppBackup, error)
	Install(context.Context, manifest.Manifest) (store.App, error)
	InstallWithinBudget(context.Context, manifest.Manifest, manifest.Resources) (store.App, error)
	GetJob(context.Context, string) (store.Job, error)
	ListJobsNeedingReconciliation(context.Context, int) ([]store.Job, error)
	ConfirmLifecycleJob(context.Context, string, string, string, string, string, store.AuditEvent) error
	CreateInstallPlan(context.Context, store.CreateInstallPlanInput) (store.InstallPlan, bool, error)
	CancelQueuedInstallPlan(context.Context, string, store.AuditEvent) (store.InstallPlan, error)
	GetInstallPlan(context.Context, string) (store.InstallPlan, error)
	ListInstallPlanSteps(context.Context, string) ([]store.InstallPlanStep, error)
	BeginInstallPlanReconciliation(context.Context, string, string) error
	GetCatalogGeneration(context.Context, string) (uint64, string, bool, error)
	RecordAudit(context.Context, store.AuditEvent) (store.AuditEvent, error)
	ListAudit(context.Context, int) ([]store.AuditEvent, error)
	ListNotifications(context.Context, string, string, int) ([]store.Notification, error)
	MarkNotificationRead(context.Context, string, string, time.Time) error
	CreateDataRetentionPreview(context.Context, string, string, string, []store.DataRetentionClass, time.Time, store.AuditEvent) (store.DataRetentionPreview, error)
	ApplyDataRetentionPreview(context.Context, string, string, string, string, string, time.Time, store.AuditEvent) (store.DataRetentionApplyResult, error)
	ListEventsAfter(context.Context, int64, int) ([]store.AppEvent, error)
	ListResourceSamples(context.Context, string, string, time.Time, time.Time, *time.Time, int) ([]store.ResourceSample, bool, error)
	GetUser(context.Context, string) (store.User, error)
	GetDevice(context.Context, string) (store.Device, error)
	ConsumeDeviceNonce(context.Context, string, string, time.Time, time.Time) (bool, error)
	ClaimFirstOwner(context.Context, string, string, store.User, store.Device) (bool, error)
	RedeemOwnerRecoveryGrant(context.Context, string, string, store.User, store.Device) (bool, error)
	CreateWorkerPairing(context.Context, string, string, string, time.Time, store.AuditEvent) error
	RedeemWorkerPairing(context.Context, string, store.Worker, store.AuditEvent) (store.Worker, error)
	ListWorkers(context.Context, string) ([]store.Worker, error)
	SetWorkerState(context.Context, string, string, string, store.AuditEvent) (store.Worker, error)
	GetWorkerForAuthentication(context.Context, string) (store.Worker, error)
	RecordWorkerHeartbeat(context.Context, string, string, time.Time) error
	CreateWorkerJob(context.Context, store.WorkerJob, store.AuditEvent) (store.WorkerJob, error)
	CreateWorkerPoolJob(context.Context, store.WorkerJob, []string, store.AuditEvent) (store.WorkerJob, error)
	GetWorkerJob(context.Context, string, string, string, time.Time) (store.WorkerJob, error)
	GetWorkerPoolJob(context.Context, string, string, time.Time) (store.WorkerJob, error)
	CancelWorkerJob(context.Context, string, string, string, store.AuditEvent) error
	CancelWorkerPoolJob(context.Context, string, string, store.AuditEvent) error
	ClaimWorkerJob(context.Context, string, string, string, time.Time) (store.WorkerJob, bool, error)
	CompleteWorkerJob(context.Context, string, string, string, string, store.WorkerJobResult, time.Time) error
	CreateMinecraftClientJob(context.Context, store.MinecraftClientJob, store.AuditEvent) (store.MinecraftClientJob, error)
	CreateMinecraftClientRestoreJob(context.Context, store.MinecraftClientJob, string, store.AuditEvent) (store.MinecraftClientJob, error)
	GetMinecraftClientJob(context.Context, string, string) (store.MinecraftClientJob, error)
	CancelMinecraftClientJob(context.Context, string, string, string, store.AuditEvent) (string, error)
	ClaimMinecraftClientJob(context.Context, string, string, string, time.Time) (store.MinecraftClientJob, bool, error)
	CompleteMinecraftClientJob(context.Context, string, string, string, string, json.RawMessage, time.Time, store.AuditEvent) error
	ExtendMinecraftClientJobLease(context.Context, string, string, string, string, time.Time) (time.Time, bool, error)
	UpdateMinecraftClientJobProgress(context.Context, string, string, string, string, store.MinecraftClientJobProgress, time.Time) error
}

type Config struct {
	PublicOrigin       string
	AppDomain          string
	AppAccess          *appaccess.Manager
	BootstrapTokenPath string
	CatalogCacheDir    string
	CatalogIndexes     map[string]catalog.VerifiedIndex
	ResourceBudget     manifest.Resources
	TrustedCatalogKeys []catalog.TrustedKey
	InstallPlanEngine  *jobs.InstallPlanEngine
	HostCaller         interface {
		Call(context.Context, hostrpc.Operation, *manifest.Manifest, string) (hostrpc.Response, error)
	}
	MinecraftPlacementSigningPrivateKey  ed25519.PrivateKey
	MinecraftPlacementSigningPublicKey   ed25519.PublicKey
	MinecraftTransferSigningPublicKey    ed25519.PublicKey
	MinecraftTransferAgeBinding          *minecraftremote.AgeRecipientBinding
	MinecraftTransferAgeBindingSignature string
	MinecraftStatusReader                hearthside.StatusReader
	MinecraftProfiles                    *profile.Store
	MinecraftPackUploads                 *packstore.Store
	MinecraftTransferArtifacts           store.MinecraftTransferArtifactWriter
	AtlasEarthquakes                     interface {
		Snapshot(context.Context) (earthquakes.Snapshot, error)
	}
	AtlasAircraft interface {
		Snapshot(context.Context) (aircraft.Snapshot, error)
	}
	AtlasFires interface {
		Snapshot(context.Context) (fires.Snapshot, error)
	}
	AtlasDisasters interface {
		Snapshot(context.Context) (disasters.Snapshot, error)
	}
	PrivateCameras interface {
		Snapshot(context.Context) (frigate.Snapshot, error)
		BirdseyeJPEG(context.Context, int) ([]byte, error)
		RecentEvents(context.Context, string, int) (frigate.EventSnapshot, error)
	}
	HomeAssistant interface {
		AllowedEntityIDs() []string
		ReadState(context.Context, string) (homeassistant.State, error)
	}
	Assistant interface {
		Turn(context.Context, string, []assistant.Tool) (assistant.Result, error)
	}
	DocumentationSearch assistant.KnowledgeSearcher
	SpeechTranscriber   wyoming.Transcriber
	MemosHTTPDoer       memostransfer.HTTPDoer
	MealieHTTPDoer      mealietransfer.HTTPDoer
	NavidromeHTTPDoer   navidrometransfer.HTTPDoer
}

type Server struct {
	config       Config
	repo         Repository
	identity     *auth.OIDC
	sessions     *auth.SessionCodec
	access       *authz.Manager
	jobs         *jobs.Engine
	installPlans *jobs.InstallPlanEngine
	host         interface {
		Call(context.Context, hostrpc.Operation, *manifest.Manifest, string) (hostrpc.Response, error)
	}
	minecraftPlacementSigningKeyMu       sync.Mutex
	minecraftPlacementBackupMu           sync.Mutex
	minecraftPlacementSigningPrivateKey  ed25519.PrivateKey
	minecraftPlacementSigningPublicKey   ed25519.PublicKey
	minecraftTransferSigningPublicKey    ed25519.PublicKey
	minecraftTransferAgeBinding          *minecraftremote.AgeRecipientBinding
	minecraftTransferAgeBindingSignature string
	minecraftStatus                      hearthside.StatusReader
	minecraftProfiles                    *profile.Store
	minecraftPackUploads                 *packstore.Store
	minecraftTransferArtifacts           store.MinecraftTransferArtifactWriter
	minecraftTransferChunkSlots          chan struct{}
	minecraftTransferExportSlots         chan struct{}
	atlasEarthquakes                     interface {
		Snapshot(context.Context) (earthquakes.Snapshot, error)
	}
	atlasAircraft interface {
		Snapshot(context.Context) (aircraft.Snapshot, error)
	}
	atlasFires interface {
		Snapshot(context.Context) (fires.Snapshot, error)
	}
	atlasDisasters interface {
		Snapshot(context.Context) (disasters.Snapshot, error)
	}
	privateCameras interface {
		Snapshot(context.Context) (frigate.Snapshot, error)
		BirdseyeJPEG(context.Context, int) ([]byte, error)
		RecentEvents(context.Context, string, int) (frigate.EventSnapshot, error)
	}
	homeAssistant interface {
		AllowedEntityIDs() []string
		ReadState(context.Context, string) (homeassistant.State, error)
	}
	assistant interface {
		Turn(context.Context, string, []assistant.Tool) (assistant.Result, error)
	}
	documentationSearch           assistant.KnowledgeSearcher
	speechTranscriber             wyoming.Transcriber
	memosHTTPDoer                 memostransfer.HTTPDoer
	memosPreviews                 *memostransfer.PreviewManager
	memosImportSlots              chan struct{}
	mealieHTTPDoer                mealietransfer.HTTPDoer
	mealiePreviews                *mealietransfer.PreviewManager
	mealieSlots                   chan struct{}
	navidromeHTTPDoer             navidrometransfer.HTTPDoer
	navidromePreviews             *navidrometransfer.PreviewManager
	navidromeSlots                chan struct{}
	catalog                       *catalog.Verifier
	catalogIndexes                map[string]catalog.VerifiedIndex
	appAccess                     *appaccess.Manager
	appProxyTransport             *http.Transport
	davAuthFailures               *davAuthFailureLimiter
	minecraftRunnerPairingLimiter *minecraftRunnerPairingRateLimiter
	appGatewayMu                  sync.Mutex
	appGatewayRuntime             map[string]appGatewayRuntimeState
	mu                            sync.Mutex
	assistantSlots                chan struct{}
	transcriptionLimit            *transcriptionLimiter
	logins                        map[string][]time.Time
	bootstrapMu                   sync.Mutex
	bootstraps                    map[string]bootstrapAttempt
	recoveries                    map[string]recoveryAttempt
}

func NewServer(config Config, repo Repository, identity *auth.OIDC, sessions *auth.SessionCodec, access *authz.Manager, engine *jobs.Engine) (*Server, error) {
	if repo == nil || identity == nil || sessions == nil || access == nil || engine == nil {
		return nil, errors.New("API requires state, identity, sessions, authorization, and lifecycle jobs")
	}
	origin, err := url.Parse(config.PublicOrigin)
	if err != nil || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" ||
		(origin.Scheme != "https" && !(origin.Scheme == "http" && (strings.EqualFold(origin.Hostname(), "localhost") || isLoopback(origin.Hostname())))) {
		return nil, errors.New("API public origin must be HTTPS or loopback HTTP without a path")
	}
	var placementPrivateKey ed25519.PrivateKey
	var placementPublicKey ed25519.PublicKey
	placementSigningKeyTransferred := false
	defer func() {
		if !placementSigningKeyTransferred {
			clear(placementPrivateKey)
			clear(placementPublicKey)
		}
	}()
	if (len(config.MinecraftPlacementSigningPrivateKey) == 0) != (len(config.MinecraftPlacementSigningPublicKey) == 0) {
		return nil, errors.New("Minecraft placement signing key pair is incomplete")
	}
	if len(config.MinecraftPlacementSigningPrivateKey) != 0 {
		if len(config.MinecraftPlacementSigningPrivateKey) != ed25519.PrivateKeySize ||
			len(config.MinecraftPlacementSigningPublicKey) != ed25519.PublicKeySize ||
			!bytes.Equal(config.MinecraftPlacementSigningPrivateKey.Public().(ed25519.PublicKey), config.MinecraftPlacementSigningPublicKey) {
			return nil, errors.New("Minecraft placement signing key pair is invalid")
		}
		placementPrivateKey = append(ed25519.PrivateKey(nil), config.MinecraftPlacementSigningPrivateKey...)
		placementPublicKey = append(ed25519.PublicKey(nil), config.MinecraftPlacementSigningPublicKey...)
		clear(config.MinecraftPlacementSigningPrivateKey)
	}
	if len(config.MinecraftTransferSigningPublicKey) != 0 && len(config.MinecraftTransferSigningPublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("Minecraft transfer signing public key is invalid")
	}
	transferSigningPublicKey := append(ed25519.PublicKey(nil), config.MinecraftTransferSigningPublicKey...)
	clear(config.MinecraftTransferSigningPublicKey)
	config.MinecraftTransferSigningPublicKey = nil
	transferAgeBindingSignature := config.MinecraftTransferAgeBindingSignature
	var transferAgeBinding *minecraftremote.AgeRecipientBinding
	if config.MinecraftTransferAgeBinding == nil && transferAgeBindingSignature != "" ||
		config.MinecraftTransferAgeBinding != nil && (transferAgeBindingSignature == "" ||
			len(transferSigningPublicKey) != ed25519.PublicKeySize || config.MinecraftTransferAgeBinding.EntityID != "homeos" ||
			config.MinecraftTransferAgeBinding.SigningKeyID != minecraftremote.Ed25519KeyID(transferSigningPublicKey) ||
			minecraftremote.VerifyAgeRecipientBinding(*config.MinecraftTransferAgeBinding, transferAgeBindingSignature, transferSigningPublicKey) != nil) {
		clear(transferSigningPublicKey)
		return nil, errors.New("Minecraft transfer age-recipient binding is invalid")
	}
	if config.MinecraftTransferAgeBinding != nil {
		binding := *config.MinecraftTransferAgeBinding
		transferAgeBinding = &binding
	}
	config.MinecraftTransferAgeBinding = nil
	config.MinecraftTransferAgeBindingSignature = ""
	// Keep the signing key pair only in the server's protected, clearable fields.
	config.MinecraftPlacementSigningPrivateKey = nil
	config.MinecraftPlacementSigningPublicKey = nil
	if config.BootstrapTokenPath == "" {
		config.BootstrapTokenPath = filepath.Join("/var/lib/homeos", "bootstrap-token")
	}
	if err := validateAppGatewayDomain(config.PublicOrigin, config.AppDomain); err != nil {
		return nil, err
	}
	if len(config.CatalogIndexes) > 0 && (!filepath.IsAbs(config.CatalogCacheDir) || filepath.Clean(config.CatalogCacheDir) != config.CatalogCacheDir) {
		return nil, errors.New("catalog cache directory must be absolute and normalized")
	}
	if config.ResourceBudget.MaxMemoryMiB == 0 {
		config.ResourceBudget.MaxMemoryMiB = 4096
	}
	if config.ResourceBudget.MaxDiskMiB == 0 {
		config.ResourceBudget.MaxDiskMiB = 102400
	}
	if config.ResourceBudget.CPUCores == 0 {
		config.ResourceBudget.CPUCores = 256
	}
	verifier, err := catalog.NewVerifier(config.TrustedCatalogKeys)
	if err != nil {
		return nil, fmt.Errorf("configure trusted app catalog keys: %w", err)
	}
	indexes := make(map[string]catalog.VerifiedIndex, len(config.CatalogIndexes))
	for sourceID, index := range config.CatalogIndexes {
		if sourceID != index.SourceID || !index.ValidAt(time.Now()) {
			return nil, fmt.Errorf("catalog index %q is not verified or current", sourceID)
		}
		indexes[sourceID] = index
	}
	appAccess := config.AppAccess
	if appAccess == nil {
		appAccess = appaccess.NewManager()
	}
	memosHTTPDoer := config.MemosHTTPDoer
	if memosHTTPDoer == nil {
		transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ResponseHeaderTimeout: 10 * time.Second, TLSHandshakeTimeout: 5 * time.Second, MaxIdleConnsPerHost: 2}
		memosHTTPDoer = &http.Client{Transport: transport, Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	navidromeHTTPDoer := config.NavidromeHTTPDoer
	if navidromeHTTPDoer == nil {
		transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ResponseHeaderTimeout: 10 * time.Second, TLSHandshakeTimeout: 5 * time.Second, MaxIdleConnsPerHost: 2}
		navidromeHTTPDoer = &http.Client{Transport: transport, Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	mealieHTTPDoer := config.MealieHTTPDoer
	if mealieHTTPDoer == nil {
		transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ResponseHeaderTimeout: 10 * time.Second, TLSHandshakeTimeout: 5 * time.Second, MaxIdleConnsPerHost: 2}
		mealieHTTPDoer = &http.Client{Transport: transport, Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	server := &Server{config: config, repo: repo, identity: identity, sessions: sessions, access: access, jobs: engine, installPlans: config.InstallPlanEngine, host: config.HostCaller, minecraftStatus: config.MinecraftStatusReader, minecraftProfiles: config.MinecraftProfiles, minecraftPackUploads: config.MinecraftPackUploads, minecraftTransferArtifacts: config.MinecraftTransferArtifacts, minecraftTransferChunkSlots: make(chan struct{}, 2), minecraftTransferExportSlots: make(chan struct{}, 1), atlasEarthquakes: config.AtlasEarthquakes, atlasAircraft: config.AtlasAircraft, atlasFires: config.AtlasFires, atlasDisasters: config.AtlasDisasters, privateCameras: config.PrivateCameras, homeAssistant: config.HomeAssistant, assistant: config.Assistant, documentationSearch: config.DocumentationSearch, speechTranscriber: config.SpeechTranscriber, memosHTTPDoer: memosHTTPDoer, memosPreviews: memostransfer.NewPreviewManager(), memosImportSlots: make(chan struct{}, 1), mealieHTTPDoer: mealieHTTPDoer, mealiePreviews: mealietransfer.NewPreviewManager(), mealieSlots: make(chan struct{}, 1), navidromeHTTPDoer: navidromeHTTPDoer, navidromePreviews: navidrometransfer.NewPreviewManager(), navidromeSlots: make(chan struct{}, 1), catalog: verifier, catalogIndexes: indexes, appAccess: appAccess, appProxyTransport: newAppProxyTransport(),
		appGatewayRuntime: make(map[string]appGatewayRuntimeState),
		assistantSlots:    make(chan struct{}, 1), transcriptionLimit: newTranscriptionLimiter(time.Now), davAuthFailures: newDAVAuthFailureLimiter(time.Now),
		minecraftRunnerPairingLimiter: newMinecraftRunnerPairingRateLimiter(time.Now),
		logins:                        make(map[string][]time.Time), bootstraps: make(map[string]bootstrapAttempt), recoveries: make(map[string]recoveryAttempt)}
	server.minecraftPlacementSigningPrivateKey = placementPrivateKey
	server.minecraftPlacementSigningPublicKey = placementPublicKey
	server.minecraftTransferSigningPublicKey = transferSigningPublicKey
	server.minecraftTransferAgeBinding = transferAgeBinding
	server.minecraftTransferAgeBindingSignature = transferAgeBindingSignature
	placementSigningKeyTransferred = true
	return server, nil
}

// Close releases idle connections held by the app gateway's shared transport.
func (s *Server) Close() {
	if s == nil {
		return
	}
	if closer, ok := s.assistant.(interface{ Close() }); ok {
		closer.Close()
	}
	if s.appProxyTransport != nil {
		s.appProxyTransport.CloseIdleConnections()
	}
	if closer, ok := s.memosHTTPDoer.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
	if closer, ok := s.mealieHTTPDoer.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
	if closer, ok := s.navidromeHTTPDoer.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
	s.minecraftPlacementSigningKeyMu.Lock()
	clear(s.minecraftPlacementSigningPrivateKey)
	s.minecraftPlacementSigningPrivateKey = nil
	clear(s.minecraftPlacementSigningPublicKey)
	s.minecraftPlacementSigningPublicKey = nil
	s.minecraftPlacementSigningKeyMu.Unlock()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/dav/", s.serveDAV)
	mux.HandleFunc("GET /api/v1/health", s.health)
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("GET /api/v1/auth/callback", s.callback)
	mux.HandleFunc("POST /api/v1/auth/logout", s.logout)
	mux.HandleFunc("GET /api/v1/auth/session", s.sessionInfo)
	mux.HandleFunc("GET /api/v1/apps", s.listApps)
	mux.HandleFunc("GET /api/v1/data-inventory", s.dataInventory)
	mux.HandleFunc("GET /api/v1/apps/{appID}/data-storage", s.appDataStorage)
	mux.HandleFunc("GET /api/v1/system/resources", s.getHostResourceUsage)
	mux.HandleFunc("GET /api/v1/system/resources/history", s.getSystemResourceHistory)
	mux.HandleFunc("GET /api/v1/system/capacity-forecast", s.getSystemCapacityForecast)
	mux.HandleFunc("GET /api/v1/catalog", s.listCatalog)
	mux.HandleFunc("GET /api/v1/catalog/{sourceID}/{appID}/{version}", s.getCatalogEntry)
	mux.HandleFunc("GET /api/v1/catalog/{sourceID}/{appID}/{version}/package", s.getCatalogPackage)
	mux.HandleFunc("POST /api/v1/catalog/install-plans", s.createCatalogInstallPlan)
	mux.HandleFunc("GET /api/v1/install-plans/{planID}", s.getInstallPlan)
	mux.HandleFunc("POST /api/v1/install-plans/{planID}/cancel", s.cancelInstallPlan)
	mux.HandleFunc("POST /api/v1/install-plans/{planID}/reconcile", s.reconcileInstallPlan)
	mux.HandleFunc("POST /api/v1/apps", s.installApp)
	mux.HandleFunc("GET /api/v1/apps/{appID}", s.getApp)
	mux.HandleFunc("POST /api/v1/apps/{appID}/access-tickets", s.createAppAccessTicket)
	mux.HandleFunc("GET /api/v1/apps/{appID}/runtime-status", s.getAppRuntimeStatus)
	mux.HandleFunc("GET /api/v1/apps/{appID}/resource-usage", s.getAppResourceUsage)
	mux.HandleFunc("GET /api/v1/apps/{appID}/resource-usage/history", s.getAppResourceHistory)
	mux.HandleFunc("GET /api/v1/apps/{appID}/logs", s.getAppLogs)
	mux.HandleFunc("GET /api/v1/apps/{appID}/backups", s.listAppBackups)
	mux.HandleFunc("POST /api/v1/apps/{appID}/backups", s.createAppBackup)
	mux.HandleFunc("POST /api/v1/apps/memos/portable-export", s.exportMemosPortable)
	mux.HandleFunc("POST /api/v1/apps/memos/portable-imports", s.previewMemosPortableImport)
	mux.HandleFunc("POST /api/v1/apps/memos/portable-imports/{previewID}/commit", s.commitMemosPortableImport)
	mux.HandleFunc("POST /api/v1/apps/mealie/portable-export", s.exportMealieRecipes)
	mux.HandleFunc("POST /api/v1/apps/mealie/portable-imports", s.previewMealieImport)
	mux.HandleFunc("POST /api/v1/apps/mealie/portable-imports/{previewID}/commit", s.commitMealieImport)
	mux.HandleFunc("POST /api/v1/apps/navidrome/portable-export", s.exportNavidromePlaylists)
	mux.HandleFunc("POST /api/v1/apps/navidrome/portable-imports", s.previewNavidromePlaylistImport)
	mux.HandleFunc("POST /api/v1/apps/navidrome/portable-imports/{previewID}/commit", s.commitNavidromePlaylistImport)
	mux.HandleFunc("GET /api/v1/apps/{appID}/secrets", s.listAppSecrets)
	mux.HandleFunc("PUT /api/v1/apps/{appID}/secrets/{name}", s.setAppSecret)
	mux.HandleFunc("DELETE /api/v1/apps/{appID}/secrets/{name}", s.deleteAppSecret)
	mux.HandleFunc("POST /api/v1/apps/calendar/dav-credentials", s.createDAVCredential)
	mux.HandleFunc("GET /api/v1/apps/calendar/dav-credentials", s.listDAVCredentials)
	mux.HandleFunc("DELETE /api/v1/apps/calendar/dav-credentials/{credentialID}", s.revokeDAVCredential)
	mux.HandleFunc("GET /api/v1/modules/minecraft/status", s.getMinecraftStatus)
	mux.HandleFunc("POST /api/v1/minecraft/runners/pairings", s.createMinecraftRunnerPairing)
	mux.HandleFunc("GET /api/v1/minecraft/runners", s.listMinecraftRunners)
	mux.HandleFunc("GET /api/v1/minecraft/runners/{runnerID}/status", s.getMinecraftRunnerStatus)
	mux.HandleFunc("GET /api/v1/minecraft/runners/{runnerID}/target-attestation-key", s.getMinecraftTargetAttestationKey)
	mux.HandleFunc("PUT /api/v1/minecraft/runners/{runnerID}/target-attestation-key", s.pinMinecraftTargetAttestationKey)
	mux.HandleFunc("POST /api/v1/minecraft/runners/{runnerID}/target-attestation-key/rotate", s.rotateMinecraftTargetAttestationKey)
	mux.HandleFunc("POST /api/v1/minecraft/runners/{runnerID}/{action}", s.changeMinecraftRunnerState)
	mux.HandleFunc("POST /api/v1/minecraft/runners/{runnerID}/jobs", s.enqueueMinecraftRunnerJob)
	mux.HandleFunc("GET /api/v1/minecraft/runners/{runnerID}/profiles/{profileID}/jobs/{jobID}", s.getMinecraftRunnerJob)
	mux.HandleFunc("POST /api/v1/minecraft/runner/{runnerID}/pairing/challenge", s.issueMinecraftRunnerPairingChallenge)
	mux.HandleFunc("POST /api/v1/minecraft/runner/{runnerID}/pairing/redeem", s.redeemMinecraftRunnerPairing)
	mux.HandleFunc("POST /api/v1/minecraft/runner/{runnerID}/heartbeat", s.heartbeatMinecraftRunner)
	mux.HandleFunc("POST /api/v1/minecraft/runner/{runnerID}/jobs/claim", s.claimMinecraftRunnerJob)
	mux.HandleFunc("PUT /api/v1/minecraft/runner/{runnerID}/transfers/{transferID}/chunks", s.receiveMinecraftTransferChunk)
	mux.HandleFunc("GET /api/v1/minecraft/runner/{runnerID}/transfers/{transferID}/chunks/{index}", s.sendMinecraftTransferChunk)
	mux.HandleFunc("GET /api/v1/minecraft/runner/{runnerID}/transfers/{transferID}/manifest", s.getMinecraftTransferManifest)
	mux.HandleFunc("POST /api/v1/minecraft/runner/{runnerID}/transfers/{transferID}/complete", s.completeMinecraftTransferDownload)
	mux.HandleFunc("POST /api/v1/minecraft/runner/{runnerID}/transfers/{transferID}/stage-receipt", s.completeMinecraftTargetStage)
	mux.HandleFunc("POST /api/v1/minecraft/runner/{runnerID}/jobs/{jobID}/progress", s.progressMinecraftRunnerJob)
	mux.HandleFunc("POST /api/v1/minecraft/runner/{runnerID}/jobs/{jobID}/stop-result", s.completeMinecraftRemoteStop)
	mux.HandleFunc("POST /api/v1/minecraft/runner/{runnerID}/jobs/{jobID}/result", s.resultMinecraftRunnerJob)
	mux.HandleFunc("GET /api/v1/modules/minecraft/backups", s.listMinecraftBackups)
	mux.HandleFunc("GET /api/v1/modules/minecraft/server-profiles", s.listMinecraftServerProfiles)
	mux.HandleFunc("POST /api/v1/modules/minecraft/server-profiles/{profileID}/placement/initialize", s.initializeMinecraftServerPlacement)
	mux.HandleFunc("POST /api/v1/modules/minecraft/server-profiles/{profileID}/placement/offload", s.beginMinecraftPlacementOffload)
	mux.HandleFunc("POST /api/v1/modules/minecraft/server-profiles/{profileID}/placement/remote-stop", s.beginMinecraftRemoteStop)
	mux.HandleFunc("POST /api/v1/modules/minecraft/server-profiles/{profileID}/placement/backup", s.backupMinecraftPlacement)
	mux.HandleFunc("POST /api/v1/modules/minecraft/server-profiles/{profileID}/placement/export", s.exportMinecraftPlacementBackup)
	mux.HandleFunc("POST /api/v1/modules/minecraft/server-profiles/{profileID}/placement/return", s.beginMinecraftRemoteReturn)
	mux.HandleFunc("POST /api/v1/modules/minecraft/server-profiles/{profileID}/placement/reconcile-remote-stop", s.enqueueMinecraftRemoteReconciliation)
	mux.HandleFunc("POST /api/v1/modules/minecraft/server-profiles/{profileID}/select", s.selectMinecraftServerProfile)
	mux.HandleFunc("POST /api/v1/modules/minecraft/server-profiles/{profileID}/update-preview", s.previewMinecraftServerProfileUpdate)
	mux.HandleFunc("POST /api/v1/modules/minecraft/server-profiles/{profileID}/update", s.applyMinecraftServerProfileUpdate)
	mux.HandleFunc("POST /api/v1/modules/minecraft/backups/{backupID}/restore", s.restoreMinecraftBackup)
	mux.HandleFunc("GET /api/v1/modules/atlas/earthquakes", s.getAtlasEarthquakes)
	mux.HandleFunc("GET /api/v1/modules/atlas/aircraft", s.getAtlasAircraft)
	mux.HandleFunc("GET /api/v1/modules/atlas/fires", s.getAtlasFires)
	mux.HandleFunc("GET /api/v1/modules/atlas/disasters", s.getAtlasDisasters)
	mux.HandleFunc("GET /api/v1/modules/private-cameras/cameras", s.getPrivateCameraStatus)
	mux.HandleFunc("GET /api/v1/modules/smart-home/entities", s.listSmartHomeEntities)
	mux.HandleFunc("GET /api/v1/modules/smart-home/entities/{entityID}", s.getSmartHomeEntity)
	mux.HandleFunc("POST /api/v1/modules/smart-home/entities/{entityID}/actions", s.controlSmartHomeEntity)
	mux.HandleFunc("GET /api/v1/modules/private-cameras/birdseye.jpg", s.getPrivateBirdseye)
	mux.HandleFunc("GET /api/v1/modules/private-cameras/events", s.getPrivateCameraEvents)
	mux.HandleFunc("POST /api/v1/assistant/turn", s.assistantTurn)
	mux.HandleFunc("GET /api/v1/assistant/provider", s.getAssistantProvider)
	mux.HandleFunc("POST /api/v1/assistant/provider/models", s.discoverAssistantProviderModels)
	mux.HandleFunc("PUT /api/v1/assistant/provider", s.configureAssistantProvider)
	mux.HandleFunc("DELETE /api/v1/assistant/provider", s.deleteAssistantProvider)
	mux.HandleFunc("POST /api/v1/assistant/transcribe", s.assistantTranscribe)
	mux.HandleFunc("POST /api/v1/modules/minecraft/server/{action}", s.controlMinecraftServer)
	mux.HandleFunc("GET /api/v1/modules/minecraft/instances", s.listMinecraftInstances)
	mux.HandleFunc("POST /api/v1/modules/minecraft/instances", s.createMinecraftInstance)
	mux.HandleFunc("GET /api/v1/modules/minecraft/instances/{instanceID}", s.getMinecraftInstance)
	mux.HandleFunc("PUT /api/v1/modules/minecraft/instances/{instanceID}", s.updateMinecraftInstance)
	mux.HandleFunc("GET /api/v1/modules/minecraft/instances/{instanceID}/export", s.exportMinecraftInstance)
	mux.HandleFunc("POST /api/v1/workers/{workerID}/minecraft-pack-uploads", s.createMinecraftPackUpload)
	mux.HandleFunc("GET /api/v1/workers/{workerID}/minecraft-pack-uploads/{uploadID}/report", s.getMinecraftPackReport)
	mux.HandleFunc("POST /api/v1/workers/{workerID}/minecraft-pack-uploads/{uploadID}/selections", s.createMinecraftPackSelection)
	mux.HandleFunc("POST /api/v1/workers/{workerID}/minecraft-pack-imports", s.createMinecraftPackImportJob)
	mux.HandleFunc("POST /api/v1/apps/{appID}/{action}", s.appAction)
	mux.HandleFunc("GET /api/v1/jobs/{jobID}", s.getJob)
	mux.HandleFunc("GET /api/v1/jobs/reconciliation", s.listReconciliationJobs)
	mux.HandleFunc("POST /api/v1/jobs/{jobID}/reconcile", s.confirmLifecycleJob)
	mux.HandleFunc("GET /api/v1/audit", s.audit)
	mux.HandleFunc("GET /api/v1/notifications", s.listNotifications)
	mux.HandleFunc("POST /api/v1/notifications/{notificationID}/read", s.markNotificationRead)
	mux.HandleFunc("POST /api/v1/data-retention/previews", s.createDataRetentionPreview)
	mux.HandleFunc("POST /api/v1/data-retention/previews/{previewID}/apply", s.applyDataRetentionPreview)
	mux.HandleFunc("POST /api/v1/workers/pairings", s.createWorkerPairing)
	mux.HandleFunc("POST /api/v1/workers/redeem", s.redeemWorkerPairing)
	mux.HandleFunc("GET /api/v1/workers", s.listWorkers)
	mux.HandleFunc("POST /api/v1/workers/{workerID}/{action}", s.changeWorkerState)
	mux.HandleFunc("POST /api/v1/workers/{workerID}/jobs", s.createWorkerJob)
	mux.HandleFunc("GET /api/v1/workers/{workerID}/jobs/{jobID}", s.getWorkerJob)
	mux.HandleFunc("POST /api/v1/workers/{workerID}/jobs/{jobID}/cancel", s.cancelWorkerJob)
	mux.HandleFunc("POST /api/v1/workers/pool/jobs", s.createWorkerPoolJob)
	mux.HandleFunc("GET /api/v1/workers/pool/jobs/{jobID}", s.getWorkerPoolJob)
	mux.HandleFunc("POST /api/v1/workers/pool/jobs/{jobID}/cancel", s.cancelWorkerPoolJob)
	mux.HandleFunc("POST /api/v1/worker/{workerID}/heartbeat", s.workerHeartbeat)
	mux.HandleFunc("POST /api/v1/worker/{workerID}/jobs/claim", s.claimWorkerJob)
	mux.HandleFunc("POST /api/v1/worker/{workerID}/jobs/{jobID}/complete", s.completeWorkerJob)
	mux.HandleFunc("POST /api/v1/workers/{workerID}/minecraft-jobs", s.createMinecraftClientJob)
	mux.HandleFunc("POST /api/v1/workers/{workerID}/minecraft-installs", s.createMinecraftClientInstallJob)
	mux.HandleFunc("POST /api/v1/workers/{workerID}/minecraft-java-provisions", s.createMinecraftJavaProvisionJob)
	mux.HandleFunc("POST /api/v1/minecraft/workers/{workerID}/instances/{instanceID}/backups", s.createMinecraftClientBackupJob)
	mux.HandleFunc("POST /api/v1/minecraft/workers/{workerID}/instances/{instanceID}/backups/{sourceBackupJobID}/restore", s.createMinecraftClientRestoreJob)
	mux.HandleFunc("POST /api/v1/workers/{workerID}/minecraft-sessions/{launchJobID}/status", s.createMinecraftClientSessionStatusJob)
	mux.HandleFunc("POST /api/v1/workers/{workerID}/minecraft-sessions/{launchJobID}/stop", s.createMinecraftClientSessionStopJob)
	mux.HandleFunc("GET /api/v1/workers/{workerID}/minecraft-jobs/{jobID}", s.getMinecraftClientJob)
	mux.HandleFunc("POST /api/v1/workers/{workerID}/minecraft-jobs/{jobID}/cancel", s.cancelMinecraftClientJob)
	mux.HandleFunc("POST /api/v1/worker/{workerID}/minecraft-jobs/claim", s.claimMinecraftClientJob)
	mux.HandleFunc("POST /api/v1/worker/{workerID}/minecraft-jobs/{jobID}/complete", s.completeMinecraftClientJob)
	mux.HandleFunc("POST /api/v1/worker/{workerID}/minecraft-jobs/{jobID}/lease", s.renewMinecraftClientJobLease)
	mux.HandleFunc("POST /api/v1/worker/{workerID}/minecraft-jobs/{jobID}/progress", s.reportMinecraftClientJobProgress)
	mux.HandleFunc("POST /api/v1/worker/{workerID}/minecraft-jobs/{jobID}/modrinth/archive", s.fetchMinecraftPackArchive)
	mux.HandleFunc("POST /api/v1/worker/{workerID}/minecraft-jobs/{jobID}/modrinth/report", s.fetchMinecraftPackReport)
	mux.HandleFunc("POST /api/v1/worker/{workerID}/minecraft-jobs/{jobID}/modrinth/selection", s.fetchMinecraftPackSelection)
	mux.HandleFunc("GET /api/v1/events", s.events)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appID, isAppHost := s.appIDForHost(r.Host); isAppHost {
			s.setAppContentSecurityHeaders(w)
			s.serveAppGateway(w, r, appID)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != s.config.PublicOrigin || !s.allowLogin(r) {
		writeError(w, http.StatusForbidden, "login_unavailable", "Login request was denied")
		return
	}
	var input struct {
		DeviceID        string `json:"deviceId"`
		BootstrapToken  string `json:"bootstrapToken,omitempty"`
		RecoveryToken   string `json:"recoveryToken,omitempty"`
		DevicePublicKey string `json:"devicePublicKey,omitempty"`
		DeviceLabel     string `json:"deviceLabel,omitempty"`
	}
	if err := decodeJSONBody(w, r, &input); err != nil || input.DeviceID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "A valid device ID is required")
		return
	}
	if !deviceIDPattern.MatchString(input.DeviceID) {
		writeError(w, http.StatusBadRequest, "invalid_request", "A valid device ID is required")
		return
	}
	device, err := s.repo.GetDevice(r.Context(), input.DeviceID)
	var bootstrap *bootstrapAttempt
	var recovery *recoveryAttempt
	if err == nil {
		if device.RevokedAt != nil || input.BootstrapToken != "" || input.RecoveryToken != "" || input.DevicePublicKey != "" {
			writeError(w, http.StatusForbidden, "device_denied", "This device is not enrolled")
			return
		}
		user, err := s.repo.GetUser(r.Context(), device.UserSubject)
		if err != nil || user.Disabled {
			writeError(w, http.StatusForbidden, "account_denied", "This account cannot sign in")
			return
		}
	} else if errors.Is(err, sql.ErrNoRows) {
		if input.BootstrapToken != "" && input.RecoveryToken == "" {
			attempt, valid := makeBootstrapAttempt(input.DeviceID, input.BootstrapToken, input.DevicePublicKey, input.DeviceLabel)
			if !valid {
				writeError(w, http.StatusForbidden, "device_denied", "This device is not enrolled")
				return
			}
			bootstrap = &attempt
		} else if input.RecoveryToken != "" && input.BootstrapToken == "" {
			attempt, valid := makeRecoveryAttempt(input.DeviceID, input.RecoveryToken, input.DevicePublicKey, input.DeviceLabel)
			if !valid {
				writeError(w, http.StatusForbidden, "device_denied", "This device is not enrolled")
				return
			}
			recovery = &attempt
		} else {
			writeError(w, http.StatusForbidden, "device_denied", "This device is not enrolled")
			return
		}
	} else {
		writeError(w, http.StatusInternalServerError, "device_lookup_failed", "Device enrollment could not be checked")
		return
	}
	authorizationURL, state, err := s.identity.BeginLoginForDevice(input.DeviceID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "identity_unavailable", "Sign-in could not be started")
		return
	}
	if bootstrap != nil || recovery != nil {
		s.bootstrapMu.Lock()
		for key, pending := range s.bootstraps {
			if !pending.expiresAt.After(time.Now()) {
				delete(s.bootstraps, key)
			}
		}
		for key, pending := range s.recoveries {
			if !pending.expiresAt.After(time.Now()) {
				delete(s.recoveries, key)
			}
		}
		if len(s.bootstraps)+len(s.recoveries) >= 1024 {
			s.bootstrapMu.Unlock()
			writeError(w, http.StatusServiceUnavailable, "setup_busy", "First owner setup is busy")
			return
		}
		if bootstrap != nil {
			bootstrap.expiresAt = time.Now().Add(5 * time.Minute)
			s.bootstraps[state] = *bootstrap
		}
		if recovery != nil {
			recovery.expiresAt = time.Now().Add(5 * time.Minute)
			s.recoveries[state] = *recovery
		}
		s.bootstrapMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: stateCookieName, Value: state, Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 300})
	writeJSON(w, http.StatusAccepted, map[string]string{"authorizationUrl": authorizationURL})
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	stateCookie, err := r.Cookie(stateCookieName)
	clearCookie(w, stateCookieName, true)
	if err != nil || state == "" || stateCookie.Value != state {
		writeError(w, http.StatusForbidden, "login_state_invalid", "Sign-in state is invalid or expired")
		return
	}
	identity, deviceID, err := s.identity.CompleteLoginForDevice(r.Context(), state, r.URL.Query().Get("code"))
	if err != nil || deviceID == "" {
		writeError(w, http.StatusUnauthorized, "identity_rejected", "Sign-in could not be verified")
		return
	}
	s.bootstrapMu.Lock()
	bootstrap, isBootstrap := s.bootstraps[state]
	delete(s.bootstraps, state)
	recovery, isRecovery := s.recoveries[state]
	delete(s.recoveries, state)
	s.bootstrapMu.Unlock()
	if isBootstrap {
		if !bootstrap.expiresAt.After(time.Now()) {
			writeError(w, http.StatusForbidden, "bootstrap_expired", "First owner setup expired")
			return
		}
		bootstrap.device.UserSubject = identity.Subject
		claimed, claimErr := s.repo.ClaimFirstOwner(r.Context(), bootstrap.tokenHash, state,
			store.User{Subject: identity.Subject, DisplayName: identity.Name}, bootstrap.device)
		if claimErr != nil || !claimed {
			writeError(w, http.StatusForbidden, "bootstrap_denied", "First owner setup could not be completed")
			return
		}
		_ = os.Remove(s.config.BootstrapTokenPath)
	}
	if isRecovery {
		if !recovery.expiresAt.After(time.Now()) || recovery.device.ID != deviceID {
			writeError(w, http.StatusForbidden, "recovery_expired", "Device recovery expired")
			return
		}
		recovery.device.UserSubject = identity.Subject
		recovered, recoveryErr := s.repo.RedeemOwnerRecoveryGrant(r.Context(), recovery.tokenHash, state,
			store.User{Subject: identity.Subject, DisplayName: identity.Name}, recovery.device)
		if recoveryErr != nil || !recovered {
			writeError(w, http.StatusForbidden, "recovery_denied", "Device recovery could not be completed")
			return
		}
	}
	user, err := s.repo.GetUser(r.Context(), identity.Subject)
	if err != nil || user.Disabled {
		writeError(w, http.StatusForbidden, "account_not_enrolled", "This identity is not enrolled in HomeOS")
		return
	}
	device, err := s.repo.GetDevice(r.Context(), deviceID)
	if err != nil || device.UserSubject != identity.Subject || device.RevokedAt != nil {
		writeError(w, http.StatusForbidden, "device_denied", "This device is not approved for this account")
		return
	}
	token, csrf, expiresAt, err := s.sessions.IssueBefore(identity.Subject, device.ID, identity.ExpiresAt)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "session_error", "A session could not be created")
		return
	}
	expiresIn := int(time.Until(expiresAt).Seconds())
	if expiresIn < 1 {
		writeError(w, http.StatusUnauthorized, "identity_expired", "Sign-in could not be verified")
		return
	}
	setSessionCookies(w, token, csrf, expiresIn)
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "expiresInSeconds": expiresIn})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	_, _, ok := s.authorizeRequest(w, r, "", authz.Read, true)
	if !ok {
		return
	}
	clearCookie(w, sessionCookieName, true)
	clearCookie(w, csrfCookieName, false)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) sessionInfo(w http.ResponseWriter, r *http.Request) {
	session, _, ok := s.authorizeRequest(w, r, "", authz.Read, false)
	if !ok {
		return
	}
	user, err := s.repo.GetUser(r.Context(), session.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "account_denied", "This account cannot sign in")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"subject": user.Subject, "displayName": user.DisplayName, "deviceId": session.DeviceID})
}

func (s *Server) listApps(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authenticate(w, r, false)
	if !ok {
		return
	}
	apps, err := s.repo.ListApps(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "state_unavailable", "App state could not be loaded")
		return
	}
	visible := make([]store.App, 0, len(apps))
	for _, app := range apps {
		if _, err := s.access.Authorize(r.Context(), session.Subject, device.ID, app.ID, authz.Read); err == nil {
			visible = append(visible, app)
		} else if !errors.Is(err, authz.ErrDenied) {
			writeError(w, http.StatusInternalServerError, "access_unavailable", "App access could not be checked")
			return
		}
	}
	writeJSON(w, http.StatusOK, visible)
}

func (s *Server) getApp(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("appID")
	if _, _, ok := s.authorizeRequest(w, r, appID, authz.Read, false); !ok {
		return
	}
	app, err := s.repo.GetApp(r.Context(), appID)
	if err != nil {
		writeError(w, http.StatusNotFound, "app_not_found", "App was not found")
		return
	}
	writeJSON(w, http.StatusOK, app)
}

func (s *Server) getAppRuntimeStatus(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("appID")
	if _, _, ok := s.authorizeRequest(w, r, appID, authz.Read, false); !ok {
		return
	}
	if s.host == nil {
		writeError(w, http.StatusServiceUnavailable, "runtime_status_unavailable", "Live runtime status is unavailable")
		return
	}
	app, err := s.repo.GetApp(r.Context(), appID)
	if err != nil {
		writeError(w, http.StatusNotFound, "app_not_found", "App was not found")
		return
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "app_manifest_invalid", "Stored app metadata is invalid")
		return
	}
	digest, err := appManifest.Digest()
	if err != nil || appManifest.AppID != appID || digest != app.Digest {
		writeError(w, http.StatusInternalServerError, "app_manifest_invalid", "Stored app metadata is invalid")
		return
	}
	var requestIDBytes [16]byte
	if _, err := rand.Read(requestIDBytes[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "runtime_status_unavailable", "Live runtime status is unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	response, err := s.host.Call(ctx, hostrpc.ReadAppStatus, &appManifest, hex.EncodeToString(requestIDBytes[:]))
	if err != nil {
		writeError(w, http.StatusBadGateway, "runtime_status_failed", "The host runtime could not report this app's status")
		return
	}
	services, err := compose.ParseStatuses(response.Output)
	if err != nil {
		writeError(w, http.StatusBadGateway, "runtime_status_invalid", "The host runtime returned an invalid status report")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"appId": appID, "appState": app.State, "observedAt": time.Now().UTC(), "services": services})
}

func (s *Server) getAppResourceUsage(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("appID")
	if _, _, ok := s.authorizeRequest(w, r, appID, authz.Read, false); !ok {
		return
	}
	if s.host == nil {
		writeError(w, http.StatusServiceUnavailable, "resource_usage_unavailable", "Live resource usage is unavailable")
		return
	}
	app, err := s.repo.GetApp(r.Context(), appID)
	if err != nil {
		writeError(w, http.StatusNotFound, "app_not_found", "App was not found")
		return
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "app_manifest_invalid", "Stored app metadata is invalid")
		return
	}
	digest, err := appManifest.Digest()
	if err != nil || appManifest.AppID != appID || digest != app.Digest {
		writeError(w, http.StatusInternalServerError, "app_manifest_invalid", "Stored app metadata is invalid")
		return
	}
	var requestIDBytes [16]byte
	if _, err := rand.Read(requestIDBytes[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "resource_usage_unavailable", "Live resource usage is unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	response, err := s.host.Call(ctx, hostrpc.ReadAppStats, &appManifest, hex.EncodeToString(requestIDBytes[:]))
	if err != nil {
		writeError(w, http.StatusBadGateway, "resource_usage_failed", "The host runtime could not report this app's resource usage")
		return
	}
	stats, err := compose.ParseStats(response.Output)
	if err != nil {
		writeError(w, http.StatusBadGateway, "resource_usage_invalid", "The host runtime returned an invalid resource report")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"appId": appID, "observedAt": time.Now().UTC(), "containers": stats})
}

func (s *Server) getHostResourceUsage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "", authz.Admin, false); !ok {
		return
	}
	if s.host == nil {
		writeError(w, http.StatusServiceUnavailable, "host_resources_unavailable", "Host resource usage is unavailable")
		return
	}
	var requestIDBytes [16]byte
	if _, err := rand.Read(requestIDBytes[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "host_resources_unavailable", "Host resource usage is unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	response, err := s.host.Call(ctx, hostrpc.ReadHostResources, nil, hex.EncodeToString(requestIDBytes[:]))
	if err != nil {
		writeError(w, http.StatusBadGateway, "host_resources_failed", "The host helper could not report resource usage")
		return
	}
	resources, err := compose.ParseHostResources(response.Output)
	if err != nil || resources.ObservedAt.After(time.Now().Add(30*time.Second)) || time.Since(resources.ObservedAt) > time.Minute {
		writeError(w, http.StatusBadGateway, "host_resources_invalid", "The host helper returned an invalid resource report")
		return
	}
	writeJSON(w, http.StatusOK, resources)
}

func (s *Server) getAppLogs(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("appID")
	session, device, ok := s.authorizeRequest(w, r, appID, authz.Admin, false)
	if !ok {
		return
	}
	if s.host == nil {
		writeError(w, http.StatusServiceUnavailable, "app_logs_unavailable", "App logs are unavailable")
		return
	}
	app, err := s.repo.GetApp(r.Context(), appID)
	if err != nil {
		writeError(w, http.StatusNotFound, "app_not_found", "App was not found")
		return
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "app_manifest_invalid", "Stored app metadata is invalid")
		return
	}
	digest, err := appManifest.Digest()
	if err != nil || appManifest.AppID != appID || digest != app.Digest {
		writeError(w, http.StatusInternalServerError, "app_manifest_invalid", "Stored app metadata is invalid")
		return
	}
	var requestIDBytes [16]byte
	if _, err := rand.Read(requestIDBytes[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "app_logs_unavailable", "App logs are unavailable")
		return
	}
	requestID := hex.EncodeToString(requestIDBytes[:])
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	response, err := s.host.Call(ctx, hostrpc.ReadAppLogs, &appManifest, requestID)
	if err != nil {
		writeError(w, http.StatusBadGateway, "app_logs_failed", "The host runtime could not read this app's logs")
		return
	}
	if len(response.Output) > 1<<20 {
		writeError(w, http.StatusBadGateway, "app_logs_too_large", "The host runtime returned too much log data")
		return
	}
	if _, err := s.repo.RecordAudit(r.Context(), store.AuditEvent{
		RequestID: requestID, ActorSubject: session.Subject, Action: "app.logs.read",
		Target: appID, Result: "success", DeviceID: device.ID,
	}); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Log access could not be recorded")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(logredact.Redact(response.Output))
}

func (s *Server) getMinecraftStatus(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "minecraft", authz.Read, false); !ok {
		return
	}
	if s.minecraftStatus == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_status_unavailable", "Minecraft server status is unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 7*time.Second)
	defer cancel()
	status, err := s.minecraftStatus.Read(ctx)
	if err != nil {
		writeError(w, http.StatusBadGateway, "minecraft_status_failed", "Minecraft server status could not be read")
		return
	}
	if status.State == "unknown" {
		writeJSON(w, http.StatusServiceUnavailable, status)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) listCatalog(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authenticate(w, r, false)
	if !ok {
		return
	}
	sources := make([]string, 0, len(s.catalogIndexes))
	for sourceID := range s.catalogIndexes {
		sources = append(sources, sourceID)
	}
	sort.Strings(sources)
	response := make([]map[string]any, 0, len(sources))
	now := time.Now()
	for _, sourceID := range sources {
		index := s.catalogIndexes[sourceID]
		if !index.ValidAt(now) {
			continue
		}
		current, err := s.catalogSnapshotCurrent(r.Context(), index)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "catalog_state_unavailable", "Accepted catalog state could not be checked")
			return
		}
		if !current {
			continue
		}
		visiblePackages := make([]catalog.IndexEntry, 0, len(index.Packages))
		for _, entry := range index.Packages {
			if _, err := s.access.Authorize(r.Context(), session.Subject, device.ID, entry.AppID, authz.Read); err == nil {
				visiblePackages = append(visiblePackages, entry)
			} else if !errors.Is(err, authz.ErrDenied) {
				writeError(w, http.StatusInternalServerError, "access_unavailable", "Catalog access could not be checked")
				return
			}
		}
		if len(visiblePackages) == 0 {
			continue
		}
		response = append(response, map[string]any{
			"sourceId": index.SourceID, "indexDigest": index.Digest, "generation": index.Generation,
			"expiresAt": index.ExpiresAt, "packages": visiblePackages,
		})
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) getCatalogEntry(w http.ResponseWriter, r *http.Request) {
	sourceID, appID, version := r.PathValue("sourceID"), r.PathValue("appID"), r.PathValue("version")
	if _, _, ok := s.authorizeRequest(w, r, appID, authz.Read, false); !ok {
		return
	}
	index, exists := s.catalogIndexes[sourceID]
	if !exists || !index.ValidAt(time.Now()) {
		writeError(w, http.StatusNotFound, "catalog_entry_not_found", "Catalog entry was not found")
		return
	}
	current, err := s.catalogSnapshotCurrent(r.Context(), index)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "catalog_state_unavailable", "Accepted catalog state could not be checked")
		return
	}
	if !current {
		writeError(w, http.StatusNotFound, "catalog_entry_not_found", "Catalog entry was not found")
		return
	}
	entry, exists := findCatalogEntry(index, appID, version)
	if !exists {
		writeError(w, http.StatusNotFound, "catalog_entry_not_found", "Catalog entry was not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sourceId": sourceID, "indexDigest": index.Digest, "generation": index.Generation,
		"expiresAt": index.ExpiresAt, "package": entry,
	})
}

func (s *Server) getCatalogPackage(w http.ResponseWriter, r *http.Request) {
	sourceID, appID, version := r.PathValue("sourceID"), r.PathValue("appID"), r.PathValue("version")
	session, device, ok := s.authorizeRequest(w, r, appID, authz.Read, false)
	if !ok {
		return
	}
	index, exists := s.catalogIndexes[sourceID]
	if !exists || !index.ValidAt(time.Now()) {
		writeError(w, http.StatusNotFound, "catalog_entry_not_found", "Catalog entry was not found")
		return
	}
	current, err := s.catalogSnapshotCurrent(r.Context(), index)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "catalog_state_unavailable", "Accepted catalog state could not be checked")
		return
	}
	if !current {
		writeError(w, http.StatusNotFound, "catalog_entry_not_found", "Catalog entry was not found")
		return
	}
	entry, exists := findCatalogEntry(index, appID, version)
	if !exists {
		writeError(w, http.StatusNotFound, "catalog_entry_not_found", "Catalog entry was not found")
		return
	}
	packageBytes, err := catalog.ReadCachedPackage(s.config.CatalogCacheDir, sourceID, entry.PackageDigest)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "catalog_package_unavailable", "The verified package is not available")
		return
	}
	if _, err := s.catalog.VerifyIndexedPackage(index, entry, packageBytes, time.Now()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "catalog_package_unavailable", "The verified package is not available")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "catalog.package.read", appID+"@"+version, "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Catalog package access could not be audited")
		return
	}
	w.Header().Set("Content-Type", "application/vnd.homeos.catalog-package+json")
	w.Header().Set("Content-Length", strconv.Itoa(len(packageBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(packageBytes)
}

func (s *Server) catalogSnapshotCurrent(ctx context.Context, index catalog.VerifiedIndex) (bool, error) {
	generation, digest, exists, err := s.repo.GetCatalogGeneration(ctx, index.SourceID)
	if err != nil {
		return false, err
	}
	return exists && generation == index.Generation && digest == index.Digest, nil
}

func findCatalogEntry(index catalog.VerifiedIndex, appID, version string) (catalog.IndexEntry, bool) {
	for _, entry := range index.Packages {
		if entry.AppID == appID && entry.Version == version {
			return entry, true
		}
	}
	return catalog.IndexEntry{}, false
}

func (s *Server) createCatalogInstallPlan(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "", authz.Admin, true)
	if !ok {
		return
	}
	if s.installPlans == nil {
		writeError(w, http.StatusServiceUnavailable, "install_plan_unavailable", "Catalog install plans are not available")
		return
	}
	requestKey, ok := idempotencyKey(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	var input struct {
		SourceID    string `json:"sourceId"`
		IndexDigest string `json:"indexDigest"`
		Roots       []struct {
			AppID   string `json:"appId"`
			Version string `json:"version"`
		} `json:"roots"`
	}
	if err := decodeJSONBody(w, r, &input); err != nil || len(input.Roots) == 0 || len(input.Roots) > 32 {
		writeError(w, http.StatusBadRequest, "invalid_install_plan", "A catalog source, index digest, and 1 to 32 root apps are required")
		return
	}
	index, exists := s.catalogIndexes[input.SourceID]
	if !exists || !index.ValidAt(time.Now()) || index.Digest != input.IndexDigest {
		writeError(w, http.StatusConflict, "catalog_snapshot_changed", "The selected catalog snapshot is not currently accepted")
		return
	}
	sort.Slice(input.Roots, func(i, j int) bool {
		if input.Roots[i].AppID == input.Roots[j].AppID {
			return input.Roots[i].Version < input.Roots[j].Version
		}
		return input.Roots[i].AppID < input.Roots[j].AppID
	})
	closure := make([]catalog.IndexEntry, 0)
	selected := make(map[string]string)
	seenRoots := make(map[string]bool)
	for _, root := range input.Roots {
		rootKey := root.AppID + "@" + root.Version
		if root.AppID == "" || root.Version == "" || seenRoots[rootKey] {
			writeError(w, http.StatusBadRequest, "invalid_install_plan", "Root app selections must be unique and include exact versions")
			return
		}
		seenRoots[rootKey] = true
		resolved, err := index.Resolve(root.AppID, root.Version)
		if err != nil {
			writeError(w, http.StatusConflict, "dependency_resolution_failed", "The selected apps have missing or conflicting dependencies")
			return
		}
		for _, entry := range resolved {
			if existing, ok := selected[entry.AppID]; ok {
				if existing != entry.Version {
					writeError(w, http.StatusConflict, "dependency_version_conflict", "Selected apps require incompatible dependency versions")
					return
				}
				continue
			}
			selected[entry.AppID] = entry.Version
			closure = append(closure, entry)
		}
	}
	if len(closure) > store.MaxInstallPlanSteps {
		writeError(w, http.StatusRequestEntityTooLarge, "install_plan_too_large", "The selected dependency closure exceeds the 64 app plan limit")
		return
	}
	planSteps := make([]store.InstallPlanStepInput, 0, len(closure))
	planManifests := make([]manifest.Manifest, 0, len(closure))
	for _, entry := range closure {
		packageBytes, err := catalog.ReadCachedPackage(s.config.CatalogCacheDir, input.SourceID, entry.PackageDigest)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "catalog_package_unavailable", "A verified dependency package is not available offline")
			return
		}
		verified, err := s.catalog.VerifyIndexedPackage(index, entry, packageBytes, time.Now())
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "catalog_package_unavailable", "A dependency package failed signature or digest verification")
			return
		}
		compatible := false
		for _, architecture := range verified.Manifest.Architectures {
			if architecture == goruntime.GOARCH {
				compatible = true
			}
		}
		if !compatible {
			writeError(w, http.StatusConflict, "unsupported_architecture", "A selected app does not support this HomeOS host")
			return
		}
		planManifests = append(planManifests, verified.Manifest)
		planSteps = append(planSteps, store.InstallPlanStepInput{PackageDigest: entry.PackageDigest, Manifest: verified.Manifest})
	}
	if err := manifest.ValidateVolumeShareClosure(planManifests); err != nil {
		writeError(w, http.StatusConflict, "shared_storage_dependency_invalid", "A selected app requests shared storage that does not match its signed dependency export")
		return
	}
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "plan_id_unavailable", "An install plan could not be created")
		return
	}
	planID := hex.EncodeToString(idBytes[:])
	plan, created, err := s.repo.CreateInstallPlan(r.Context(), store.CreateInstallPlanInput{ID: planID, RequestKey: requestKey,
		RequestedBy: session.Subject, SourceID: input.SourceID, IndexDigest: index.Digest, IndexGeneration: index.Generation,
		Steps: planSteps, Budget: s.config.ResourceBudget})
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "catalog.install-plan.create", input.SourceID, "failure")
		writeError(w, http.StatusConflict, "install_plan_rejected", "The install plan conflicts with current apps, resource limits, or accepted catalog state")
		return
	}
	if plan.State == "queued" {
		if err := s.installPlans.Submit(r.Context(), plan.ID); err != nil {
			_ = s.recordAPIAction(r.Context(), r, session, device, "catalog.install-plan.queue", plan.ID, "failure")
			writeError(w, http.StatusServiceUnavailable, "install_plan_queue_unavailable", "The install plan was saved but could not be queued immediately")
			return
		}
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "catalog.install-plan.request", plan.ID, "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Install plan submission could not be audited")
		return
	}
	steps, err := s.repo.ListInstallPlanSteps(r.Context(), plan.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "install_plan_unavailable", "Install plan progress could not be loaded")
		return
	}
	status := http.StatusAccepted
	if !created {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{"plan": plan, "steps": steps})
}

func (s *Server) getInstallPlan(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "", authz.Admin, false); !ok {
		return
	}
	plan, err := s.repo.GetInstallPlan(r.Context(), r.PathValue("planID"))
	if err != nil {
		writeError(w, http.StatusNotFound, "install_plan_not_found", "Install plan was not found")
		return
	}
	steps, err := s.repo.ListInstallPlanSteps(r.Context(), plan.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "install_plan_unavailable", "Install plan progress could not be loaded")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plan": plan, "steps": steps})
}

func (s *Server) cancelInstallPlan(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "", authz.Admin, true)
	if !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1))
	if err != nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_cancel_request", "Install plan cancellation does not accept a body")
		return
	}
	planID := r.PathValue("planID")
	plan, err := s.repo.CancelQueuedInstallPlan(r.Context(), planID, store.AuditEvent{
		RequestID: planID, ActorSubject: session.Subject, DeviceID: device.ID,
		Action: "catalog.install-plan.cancel", Target: planID, Result: "success",
	})
	if errors.Is(err, store.ErrInstallPlanNotQueued) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "catalog.install-plan.cancel", planID, "failure")
		writeError(w, http.StatusConflict, "install_plan_not_cancellable", "Install plan has already started or completed")
		return
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "install_plan_not_found", "Install plan was not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "install_plan_unavailable", "Install plan could not be cancelled")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"planId": plan.ID, "state": plan.State})
}

func (s *Server) reconcileInstallPlan(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "", authz.Admin, true)
	if !ok {
		return
	}
	if s.installPlans == nil {
		writeError(w, http.StatusServiceUnavailable, "install_plan_unavailable", "Install plan reconciliation is not available")
		return
	}
	if _, ok := idempotencyKey(r); !ok {
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	var input struct {
		Action string `json:"action"`
	}
	if err := decodeJSONBody(w, r, &input); err != nil || input.Action != "rollback" {
		writeError(w, http.StatusBadRequest, "invalid_reconciliation_action", "The only supported reconciliation action is rollback")
		return
	}
	planID := r.PathValue("planID")
	plan, err := s.repo.GetInstallPlan(r.Context(), planID)
	if err != nil {
		writeError(w, http.StatusNotFound, "install_plan_not_found", "Install plan was not found")
		return
	}
	if plan.State == "needs-reconciliation" {
		if err := s.repo.BeginInstallPlanReconciliation(r.Context(), planID, session.Subject); err != nil {
			writeError(w, http.StatusConflict, "reconciliation_unavailable", "Install plan is no longer awaiting reconciliation")
			return
		}
	} else if plan.State != "rolling-back" {
		writeError(w, http.StatusConflict, "reconciliation_unavailable", "Install plan is not awaiting reconciliation")
		return
	}
	if err := s.installPlans.SubmitReconciliation(r.Context(), planID); err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "catalog.install-plan.reconcile", planID, "failure")
		writeError(w, http.StatusServiceUnavailable, "reconciliation_queue_unavailable", "The rollback was saved and will be retried, but could not be queued immediately")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "catalog.install-plan.reconcile", planID, "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Install plan reconciliation could not be audited")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"planId": planID, "state": "rolling-back"})
}

func (s *Server) installApp(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "", authz.Admin, true)
	if !ok {
		return
	}
	requestKey, ok := idempotencyKey(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request body is too large")
		return
	}
	verifiedPackage, err := s.catalog.Verify(body, time.Now())
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "app.install", "untrusted-package", "failure")
		writeError(w, http.StatusBadRequest, "untrusted_catalog_package", "App package is invalid or not signed by a trusted catalog")
		return
	}
	appManifest := verifiedPackage.Manifest
	if len(appManifest.Dependencies) != 0 {
		_ = s.recordAPIAction(r.Context(), r, session, device, "app.install", appManifest.AppID, "failure")
		writeError(w, http.StatusConflict, "dependency_install_unavailable", "This app requires dependencies that cannot yet be installed as one recoverable operation")
		return
	}
	app, err := s.repo.InstallWithinBudget(r.Context(), appManifest, s.config.ResourceBudget)
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "app.stage", appManifest.AppID, "failure")
		writeError(w, http.StatusConflict, "app_stage_failed", "App could not be staged")
		return
	}
	if app.State != "staged" {
		_ = s.recordAPIAction(r.Context(), r, session, device, "app.stage", app.ID, "failure")
		writeError(w, http.StatusConflict, "app_not_staged", "App is not in a state that can be installed")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "app.stage", app.ID, "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "App staging could not be audited")
		return
	}
	job, _, err := s.jobs.Submit(r.Context(), app.ID, requestKey, "install", session.Subject)
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "app.install.request", app.ID, "failure")
		writeError(w, http.StatusServiceUnavailable, "job_unavailable", "Install job could not be queued")
		return
	}
	_ = s.recordAPIAction(r.Context(), r, session, device, "app.install.request", app.ID, "success")
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) appAction(w http.ResponseWriter, r *http.Request) {
	appID, action := r.PathValue("appID"), r.PathValue("action")
	operation := action
	permission := authz.Operate
	switch action {
	case "start", "stop", "restart":
	case "remove":
		permission = authz.Manage
	default:
		writeError(w, http.StatusNotFound, "route_not_found", "Route was not found")
		return
	}
	session, device, ok := s.authorizeRequest(w, r, appID, permission, true)
	if !ok {
		return
	}
	if _, err := s.repo.GetApp(r.Context(), appID); err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "app."+action, appID, "failure")
		writeError(w, http.StatusNotFound, "app_not_found", "App was not found")
		return
	}
	requestKey, ok := idempotencyKey(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	job, _, err := s.jobs.Submit(r.Context(), appID, requestKey, operation, session.Subject)
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "app."+operation+".request", appID, "failure")
		writeError(w, http.StatusServiceUnavailable, "job_unavailable", "App operation could not be queued")
		return
	}
	_ = s.recordAPIAction(r.Context(), r, session, device, "app."+operation+".request", appID, "success")
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authenticate(w, r, false)
	if !ok {
		return
	}
	job, err := s.repo.GetJob(r.Context(), r.PathValue("jobID"))
	if err != nil {
		writeError(w, http.StatusNotFound, "job_not_found", "Job was not found")
		return
	}
	if _, err := s.access.Authorize(r.Context(), session.Subject, device.ID, job.AppID, authz.Read); err != nil {
		writeError(w, http.StatusForbidden, "access_denied", "Access was denied")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) listReconciliationJobs(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "", authz.Admin, false); !ok {
		return
	}
	limit := 100
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 1000 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "Reconciliation limit must be between 1 and 1000")
			return
		}
		limit = parsed
	}
	queued, err := s.repo.ListJobsNeedingReconciliation(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "reconciliation_unavailable", "The lifecycle reconciliation queue could not be loaded")
		return
	}
	writeJSON(w, http.StatusOK, queued)
}

func (s *Server) confirmLifecycleJob(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "", authz.Admin, true)
	if !ok {
		return
	}
	var input struct {
		Action string `json:"action"`
	}
	if err := decodeJSONBody(w, r, &input); err != nil || (input.Action != "confirm-observed-state" && input.Action != "reconcile-app-backup") {
		writeError(w, http.StatusBadRequest, "invalid_reconciliation_action", "The requested reconciliation action is not supported")
		return
	}
	if input.Action == "reconcile-app-backup" {
		s.reconcileAppBackup(w, r, session, device)
		return
	}
	if s.host == nil {
		writeError(w, http.StatusServiceUnavailable, "runtime_reconciliation_unavailable", "Live runtime state is unavailable")
		return
	}
	job, err := s.repo.GetJob(r.Context(), r.PathValue("jobID"))
	if err != nil {
		writeError(w, http.StatusNotFound, "job_not_found", "Lifecycle job was not found")
		return
	}
	if job.State != "needs-reconciliation" {
		writeError(w, http.StatusConflict, "job_not_reconcilable", "Lifecycle job is not awaiting reconciliation")
		return
	}
	if !lifecycleOperationReconcilable(job.Operation) {
		writeError(w, http.StatusConflict, "job_reconciliation_unsupported", "This lifecycle operation cannot be reconciled automatically")
		return
	}
	app, err := s.repo.GetApp(r.Context(), job.AppID)
	if err != nil {
		writeError(w, http.StatusNotFound, "app_not_found", "App metadata was not found")
		return
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil || appManifest.AppID != job.AppID {
		writeError(w, http.StatusInternalServerError, "app_manifest_invalid", "Stored app metadata is invalid")
		return
	}
	digest, err := appManifest.Digest()
	if err != nil || digest != app.Digest {
		writeError(w, http.StatusInternalServerError, "app_manifest_invalid", "Stored app metadata is invalid")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	response, err := s.host.Call(ctx, hostrpc.ReadAppStatus, &appManifest, job.ID+"-reconcile-status")
	if err != nil {
		_ = s.recordAPIAction(ctx, r, session, device, "lifecycle-job.reconcile.confirm", job.ID, "failure")
		writeError(w, http.StatusBadGateway, "runtime_reconciliation_failed", "Live runtime state could not be checked")
		return
	}
	observed, err := compose.ObserveStableState(response.Output, appManifest)
	if err != nil {
		_ = s.recordAPIAction(ctx, r, session, device, "lifecycle-job.reconcile.confirm", job.ID, "failure")
		writeError(w, http.StatusConflict, "runtime_state_not_confirmed", "Live app state does not yet match the interrupted operation")
		return
	}
	appState, jobState, ok := lifecycleReconciledOutcome(job.Operation, job.PriorAppState, observed)
	if !ok {
		_ = s.recordAPIAction(ctx, r, session, device, "lifecycle-job.reconcile.confirm", job.ID, "failure")
		writeError(w, http.StatusConflict, "runtime_state_not_confirmed", "Live app state is not an accepted stable outcome for this interrupted operation")
		return
	}
	requestID := r.Header.Get("X-HomeOS-Request-ID")
	if requestID == "" {
		writeError(w, http.StatusUnauthorized, "device_proof_invalid", "A signed request ID is required")
		return
	}
	message := "operator confirmed the live runtime state after an interrupted lifecycle job"
	if jobState == "failed" {
		message = "operator confirmed the prior stable runtime state after the interrupted lifecycle operation failed"
	}
	if err := s.repo.ConfirmLifecycleJob(r.Context(), job.ID, job.AppID, appState, jobState, message,
		store.AuditEvent{RequestID: requestID, ActorSubject: session.Subject, DeviceID: device.ID,
			Action: "lifecycle-job.reconcile.confirm", Target: job.ID, Result: "success"}); err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "lifecycle-job.reconcile.confirm", job.ID, "failure")
		writeError(w, http.StatusConflict, "job_reconciliation_conflict", "Lifecycle state changed before confirmation could be saved")
		return
	}
	updated, err := s.repo.GetJob(r.Context(), job.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "job_unavailable", "Reconciled job could not be loaded")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) reconcileAppBackup(w http.ResponseWriter, r *http.Request, session auth.Session, device store.Device) {
	if s.host == nil {
		writeError(w, http.StatusServiceUnavailable, "backup_reconciliation_unavailable", "The backup journal is unavailable")
		return
	}
	jobID := r.PathValue("jobID")
	if !appBackupJobIDValid(jobID) {
		writeError(w, http.StatusNotFound, "job_not_found", "Backup job was not found")
		return
	}
	job, err := s.repo.GetJob(r.Context(), jobID)
	if err != nil || job.Operation != "backup" {
		writeError(w, http.StatusNotFound, "job_not_found", "Backup job was not found")
		return
	}
	if job.State != "needs-reconciliation" {
		writeError(w, http.StatusConflict, "job_not_reconcilable", "Backup job is not awaiting reconciliation")
		return
	}
	app, err := s.repo.GetApp(r.Context(), job.AppID)
	if err != nil {
		writeError(w, http.StatusNotFound, "app_not_found", "App metadata was not found")
		return
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil || appManifest.AppID != job.AppID {
		writeError(w, http.StatusInternalServerError, "app_manifest_invalid", "Stored app metadata is invalid")
		return
	}
	digest, err := appManifest.Digest()
	if err != nil || digest != app.Digest {
		writeError(w, http.StatusInternalServerError, "app_manifest_invalid", "Stored app metadata is invalid")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	response, err := s.host.Call(ctx, hostrpc.ReadAppBackupJournal, &appManifest, job.ID)
	if err != nil || response.RequestID != job.ID {
		_ = s.recordAPIAction(ctx, r, session, device, "app.backup.reconcile", job.ID, "failure")
		writeError(w, http.StatusBadGateway, "backup_journal_unavailable", "The host backup journal could not be verified")
		return
	}
	journal, err := hostrpc.DecodeAppBackupJournalResult(response.Output)
	if err != nil {
		_ = s.recordAPIAction(ctx, r, session, device, "app.backup.reconcile", job.ID, "failure")
		writeError(w, http.StatusBadGateway, "backup_journal_invalid", "The host returned invalid backup journal metadata")
		return
	}
	if journal.State != "complete" {
		_ = s.recordAPIAction(ctx, r, session, device, "app.backup.reconcile", job.ID, "failure")
		writeError(w, http.StatusConflict, "backup_outcome_unconfirmed", "The backup journal does not confirm a completed archive; the job remains held for manual recovery")
		return
	}
	requestID := r.Header.Get("X-HomeOS-Request-ID")
	if requestID == "" {
		writeError(w, http.StatusUnauthorized, "device_proof_invalid", "A signed request ID is required")
		return
	}
	backup := store.AppBackup{ID: journal.Result.BackupID, JobID: job.ID, AppID: job.AppID, AppDigest: digest,
		SigningKeyID: journal.Result.SigningKeyID, CreatedAt: time.Now().UTC()}
	result, err := json.Marshal(journal.Result)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "backup_reconciliation_failed", "Backup result could not be saved")
		return
	}
	event := store.AuditEvent{RequestID: requestID, ActorSubject: session.Subject, DeviceID: device.ID,
		Action: "app.backup.reconcile", Target: job.ID, Result: "success"}
	type appBackupCompletionStore interface {
		CompleteAppBackupJob(context.Context, string, store.AppBackup, json.RawMessage, store.AuditEvent) error
	}
	completionStore, ok := s.repo.(appBackupCompletionStore)
	if !ok || completionStore.CompleteAppBackupJob(r.Context(), job.ID, backup, result, store.AuditEvent{
		RequestID: requestID, ActorSubject: job.RequestedBy, Action: "app.backup.create", Target: backup.ID, Result: "success",
	}) != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "app.backup.reconcile", job.ID, "failure")
		writeError(w, http.StatusConflict, "backup_reconciliation_conflict", "The completed backup could not be committed to HomeOS inventory")
		return
	}
	if _, err := s.repo.RecordAudit(r.Context(), event); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Backup reconciliation succeeded but its operator audit could not be saved")
		return
	}
	updated, err := s.repo.GetJob(r.Context(), job.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "job_unavailable", "Reconciled backup job could not be loaded")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func lifecycleOperationReconcilable(operation string) bool {
	switch operation {
	case "install", "start", "restart":
		return true
	case "stop":
		return true
	case "remove":
		return true
	default:
		return false
	}
}

func lifecycleReconciledOutcome(operation, priorAppState, observed string) (string, string, bool) {
	switch operation {
	case "install":
		if observed == "running" {
			return "running", "succeeded", true
		}
		if (observed == "empty" || observed == "stopped") && (priorAppState == "staged" || priorAppState == "stopped") {
			return priorAppState, "failed", true
		}
	case "start":
		if observed == "running" {
			return "running", "succeeded", true
		}
		if observed == "stopped" && priorAppState == "stopped" {
			return "stopped", "failed", true
		}
	case "restart":
		if observed == "running" {
			return "running", "succeeded", true
		}
	case "stop":
		if observed == "stopped" {
			return "stopped", "succeeded", true
		}
		if observed == "running" && priorAppState == "running" {
			return "running", "failed", true
		}
	case "remove":
		if observed == "empty" {
			return "removed", "succeeded", true
		}
		if (observed == "running" || observed == "stopped") && priorAppState == observed {
			return priorAppState, "failed", true
		}
	}
	return "", "", false
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "", authz.Admin, false); !ok {
		return
	}
	limit := 100
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 1000 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "Audit limit must be between 1 and 1000")
			return
		}
		limit = parsed
	}
	events, err := s.repo.ListAudit(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Audit history could not be loaded")
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authenticate(w, r, false)
	if !ok {
		return
	}
	cursor, err := s.decodeEventCursor(r.Header.Get("Last-Event-ID"), session, device)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_event_cursor", "Event cursor is invalid or belongs to another device")
		return
	}
	queryValue := r.URL.Query().Get("after")
	queryCursor, err := s.decodeEventCursor(queryValue, session, device)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_event_cursor", "Event cursor is invalid or belongs to another device")
		return
	}
	if queryValue != "" && queryCursor > cursor {
		cursor = queryCursor
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "stream_unavailable", "Event streaming is unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	deadline := time.NewTimer(10 * time.Minute)
	defer deadline.Stop()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		batch, err := s.repo.ListEventsAfter(r.Context(), cursor, 100)
		if err != nil {
			return
		}
		for _, event := range batch {
			cursor = event.ID
			if _, err := s.access.Authorize(r.Context(), session.Subject, device.ID, event.AppID, authz.Read); err != nil {
				if errors.Is(err, authz.ErrDenied) {
					continue
				}
				return
			}
			encoded, err := json.Marshal(struct {
				AppID     string    `json:"appId"`
				Type      string    `json:"type"`
				Message   string    `json:"message"`
				CreatedAt time.Time `json:"createdAt"`
			}{AppID: event.AppID, Type: event.Type, Message: event.Message, CreatedAt: event.CreatedAt})
			if err != nil {
				continue
			}
			id, err := s.encodeEventCursor(event.ID, session, device)
			if err != nil {
				return
			}
			_, _ = fmt.Fprintf(w, "id: %s\nevent: app-state\ndata: %s\n\n", id, encoded)
			flusher.Flush()
		}
		select {
		case <-r.Context().Done():
			return
		case <-deadline.C:
			return
		case <-ticker.C:
		}
	}
}

type eventCursorClaims struct {
	Version  int    `json:"v"`
	Subject  string `json:"sub"`
	DeviceID string `json:"device"`
	Position int64  `json:"position"`
}

func (s *Server) encodeEventCursor(position int64, session auth.Session, device store.Device) (string, error) {
	if position < 0 || session.Subject == "" || device.ID == "" || device.ID != session.DeviceID {
		return "", errors.New("event cursor claims are invalid")
	}
	encoded, err := json.Marshal(eventCursorClaims{Version: 1, Subject: session.Subject, DeviceID: device.ID, Position: position})
	if err != nil {
		return "", fmt.Errorf("encode event cursor: %w", err)
	}
	token, err := s.sessions.SealOpaque("event-cursor-v1", encoded)
	if err != nil {
		return "", fmt.Errorf("seal event cursor: %w", err)
	}
	return token, nil
}

func (s *Server) decodeEventCursor(value string, session auth.Session, device store.Device) (int64, error) {
	if value == "" {
		return 0, nil
	}
	if device.ID == "" || device.ID != session.DeviceID || session.Subject == "" {
		return 0, errors.New("event cursor identity is invalid")
	}
	encoded, err := s.sessions.OpenOpaque("event-cursor-v1", value)
	if err != nil {
		return 0, errors.New("event cursor is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var claims eventCursorClaims
	if err := decoder.Decode(&claims); err != nil {
		return 0, errors.New("event cursor claims are invalid")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return 0, errors.New("event cursor claims contain trailing data")
	}
	if claims.Version != 1 || claims.Subject != session.Subject || claims.DeviceID != device.ID || claims.Position < 0 {
		return 0, errors.New("event cursor claims do not match this device")
	}
	return claims.Position, nil
}

func (s *Server) authorizeRequest(w http.ResponseWriter, r *http.Request, appID string, action authz.Action, mutating bool) (auth.Session, store.Device, bool) {
	session, device, ok := s.authenticate(w, r, mutating)
	return s.authorizeAuthenticatedRequest(w, r, appID, action, session, device, ok)
}

func (s *Server) authorizeStreamingRequest(w http.ResponseWriter, r *http.Request, appID string, action authz.Action) (auth.Session, store.Device, bool) {
	session, device, ok := s.authenticateStreaming(w, r)
	return s.authorizeAuthenticatedRequest(w, r, appID, action, session, device, ok)
}

func (s *Server) authorizeAuthenticatedRequest(w http.ResponseWriter, r *http.Request, appID string, action authz.Action,
	session auth.Session, device store.Device, ok bool) (auth.Session, store.Device, bool) {
	if !ok {
		return auth.Session{}, store.Device{}, false
	}
	if _, err := s.access.Authorize(r.Context(), session.Subject, device.ID, appID, action); err != nil {
		if errors.Is(err, authz.ErrDenied) {
			_ = s.recordAPIAction(r.Context(), r, session, device, "access.denied", appID, "denied")
			writeError(w, http.StatusForbidden, "access_denied", "Access was denied")
		} else {
			_ = s.recordAPIAction(r.Context(), r, session, device, "access.check", appID, "failure")
			writeError(w, http.StatusInternalServerError, "access_unavailable", "Access could not be checked")
		}
		return auth.Session{}, store.Device{}, false
	}
	return session, device, true
}

func (s *Server) recordAPIAction(ctx context.Context, r *http.Request, session auth.Session, device store.Device, action, target, result string) error {
	requestID := r.Header.Get("X-HomeOS-Request-ID")
	if requestID == "" {
		return errors.New("signed request ID is required for API audit records")
	}
	_, err := s.repo.RecordAudit(ctx, store.AuditEvent{RequestID: requestID, ActorSubject: session.Subject,
		DeviceID: device.ID, Action: action, Target: target, Result: result})
	return err
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, mutating bool) (auth.Session, store.Device, bool) {
	return s.authenticateUsingProof(w, r, mutating, func(device store.Device, now time.Time) (auth.DeviceProof, int, string, string, error) {
		body, err := readBody(r)
		if err != nil {
			return auth.DeviceProof{}, http.StatusRequestEntityTooLarge, "request_too_large", "Request body is too large", err
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		idempotencyValues := r.Header.Values("Idempotency-Key")
		if len(idempotencyValues) > 1 {
			return auth.DeviceProof{}, http.StatusUnauthorized, "device_proof_invalid", "This device request could not be verified", errors.New("duplicate idempotency header")
		}
		idempotencyKey := ""
		if len(idempotencyValues) == 1 {
			idempotencyKey = idempotencyValues[0]
		}
		proof, err := auth.VerifyDeviceProofWithIdempotency(device.PublicKey, r.Method, r.URL.RequestURI(),
			r.Header.Get("X-HomeOS-Request-ID"), r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"),
			body, idempotencyKey, now)
		if err != nil {
			return auth.DeviceProof{}, http.StatusUnauthorized, "device_proof_invalid", "This device request could not be verified", err
		}
		return proof, 0, "", "", nil
	})
}

func (s *Server) authenticateStreaming(w http.ResponseWriter, r *http.Request) (auth.Session, store.Device, bool) {
	return s.authenticateUsingProof(w, r, true, func(device store.Device, now time.Time) (auth.DeviceProof, int, string, string, error) {
		length := r.ContentLength
		lengthHeader := r.Header.Get("Content-Length")
		if length <= 0 || lengthHeader == "" || lengthHeader != strconv.FormatInt(length, 10) {
			return auth.DeviceProof{}, http.StatusBadRequest, "invalid_stream", "Stream content length is invalid", errors.New("stream content length is missing or noncanonical")
		}
		idempotency, ok := idempotencyKey(r)
		if !ok {
			return auth.DeviceProof{}, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required", errors.New("stream idempotency key is invalid")
		}
		proof, err := auth.VerifyDeviceProofWithContentDigest(device.PublicKey, r.Method, r.URL.RequestURI(),
			r.Header.Get("X-HomeOS-Request-ID"), r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"),
			length, r.Header.Get("X-HomeOS-Content-SHA256"), idempotency, now)
		if err != nil {
			return auth.DeviceProof{}, http.StatusUnauthorized, "device_proof_invalid", "This device request could not be verified", err
		}
		return proof, 0, "", "", nil
	})
}

func (s *Server) authenticateUsingProof(w http.ResponseWriter, r *http.Request, mutating bool,
	verify func(store.Device, time.Time) (auth.DeviceProof, int, string, string, error)) (auth.Session, store.Device, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "session_required", "Sign-in is required")
		return auth.Session{}, store.Device{}, false
	}
	session, err := s.sessions.Verify(cookie.Value)
	if err != nil {
		clearCookie(w, sessionCookieName, true)
		writeError(w, http.StatusUnauthorized, "session_invalid", "Sign-in is required")
		return auth.Session{}, store.Device{}, false
	}
	user, err := s.repo.GetUser(r.Context(), session.Subject)
	if errors.Is(err, sql.ErrNoRows) || err == nil && user.Disabled {
		clearCookie(w, sessionCookieName, true)
		clearCookie(w, csrfCookieName, false)
		writeError(w, http.StatusUnauthorized, "account_denied", "This account cannot access HomeOS")
		return auth.Session{}, store.Device{}, false
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "account_check_unavailable", "Account access could not be checked")
		return auth.Session{}, store.Device{}, false
	}
	device, err := s.repo.GetDevice(r.Context(), session.DeviceID)
	if err != nil || device.UserSubject != session.Subject || device.RevokedAt != nil {
		clearCookie(w, sessionCookieName, true)
		writeError(w, http.StatusUnauthorized, "device_denied", "This device cannot access HomeOS")
		return auth.Session{}, store.Device{}, false
	}
	proof, status, code, message, err := verify(device, time.Now())
	if err != nil {
		writeError(w, status, code, message)
		return auth.Session{}, store.Device{}, false
	}
	consumed, err := s.repo.ConsumeDeviceNonce(r.Context(), device.ID, proof.RequestID, time.Now().Add(2*time.Minute), time.Now())
	if err != nil || !consumed {
		writeError(w, http.StatusUnauthorized, "device_proof_replayed", "This device request has expired or was already used")
		return auth.Session{}, store.Device{}, false
	}
	if mutating {
		csrf, cookieErr := r.Cookie(csrfCookieName)
		if cookieErr != nil || !auth.VerifyCSRF(session, csrf.Value, r.Header.Get("X-CSRF-Token"), r.Header.Get("Origin"), s.config.PublicOrigin) {
			writeError(w, http.StatusForbidden, "csrf_denied", "Request origin could not be verified")
			return auth.Session{}, store.Device{}, false
		}
	}
	return session, device, true
}

func (s *Server) allowLogin(r *http.Request) bool {
	address, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		address = r.RemoteAddr
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.logins[address][:0]
	for _, attempt := range s.logins[address] {
		if now.Sub(attempt) < time.Minute {
			previous = append(previous, attempt)
		}
	}
	if len(previous) >= 10 {
		s.logins[address] = previous
		return false
	}
	s.logins[address] = append(previous, now)
	return true
}

func idempotencyKey(r *http.Request) (string, bool) {
	value := r.Header.Get("Idempotency-Key")
	if len(r.Header.Values("Idempotency-Key")) != 1 || len(value) < 20 || len(value) > 128 || value != strings.TrimSpace(value) || strings.ContainsAny(value, "\r\n") {
		return "", false
	}
	return value, true
}

func makeBootstrapAttempt(deviceID, bootstrapToken, devicePublicKey, deviceLabel string) (bootstrapAttempt, bool) {
	if !deviceIDPattern.MatchString(deviceID) || len(deviceLabel) < 1 || len(deviceLabel) > 128 {
		return bootstrapAttempt{}, false
	}
	token := strings.TrimSpace(bootstrapToken)
	decodedToken, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decodedToken) != 32 {
		return bootstrapAttempt{}, false
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(devicePublicKey)
	if err != nil || len(publicKey) != 32 {
		return bootstrapAttempt{}, false
	}
	digest := sha256.Sum256([]byte(token))
	return bootstrapAttempt{tokenHash: hex.EncodeToString(digest[:]), device: store.Device{
		ID: deviceID, PublicKey: devicePublicKey, Label: strings.TrimSpace(deviceLabel),
	}}, true
}

func makeRecoveryAttempt(deviceID, recoveryToken, devicePublicKey, deviceLabel string) (recoveryAttempt, bool) {
	if !deviceIDPattern.MatchString(deviceID) || len(strings.TrimSpace(deviceLabel)) < 1 || len(deviceLabel) > 128 {
		return recoveryAttempt{}, false
	}
	token := strings.TrimSpace(recoveryToken)
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		return recoveryAttempt{}, false
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(devicePublicKey)
	if err != nil || len(publicKey) != 32 {
		return recoveryAttempt{}, false
	}
	digest := sha256.Sum256([]byte(token))
	return recoveryAttempt{tokenHash: hex.EncodeToString(digest[:]), device: store.Device{ID: deviceID, PublicKey: devicePublicKey, Label: strings.TrimSpace(deviceLabel)}}, true
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, target any) error {
	body, err := readBody(r)
	if err != nil {
		return err
	}
	if err := manifest.ValidateJSON(body); err != nil {
		return fmt.Errorf("request JSON is malformed or ambiguous: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return errors.New("request contains multiple JSON values")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return nil
}

func readBody(r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAPIRequest+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxAPIRequest {
		return nil, errors.New("request is too large")
	}
	return body, nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": code, "message": message})
}

func setSessionCookies(w http.ResponseWriter, token, csrf string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: token, Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: csrf, Path: "/", Secure: true,
		HttpOnly: false, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}

func clearCookie(w http.ResponseWriter, name string, httpOnly bool) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", Secure: true, HttpOnly: httpOnly,
		SameSite: http.SameSiteStrictMode, MaxAge: -1, Expires: time.Unix(1, 0)})
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
