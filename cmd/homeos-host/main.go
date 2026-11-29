package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	goruntime "runtime"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"homeos/internal/appbackup"
	"homeos/internal/appegress"
	"homeos/internal/appsecrets"
	"homeos/internal/config"
	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/minecraft/runnergate"
	"homeos/internal/minecraft/runnertrust"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

func main() {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		slog.Error("invalid configuration", "error", err)
		os.Exit(2)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.AllowedClientUID == 0 {
		logger.Error("host helper requires HOMEOS_CLIENT_UID for the unprivileged control service")
		os.Exit(2)
	}
	runtime := compose.Runner{
		Binary: cfg.ComposeBinary, ProjectRoot: cfg.ProjectRoot,
		Egress: appegress.Client{SocketPath: "/run/homeos-app-egress/control.sock"},
		Policy: compose.Policy{
			LANBindAddress: cfg.LANBindAddress, HostArchitecture: goruntime.GOARCH, SecretRoot: cfg.AppSecretRoot,
			MaxMemoryMiB: cfg.MaxMemoryBytes / (1 << 20), MaxDiskMiB: cfg.MaxDiskBytes / (1 << 20),
			MaxCPUCores: float64(goruntime.NumCPU()),
		},
	}
	server := hostrpc.Server{SocketPath: cfg.SocketPath, AllowedUID: cfg.AllowedClientUID, Runtime: runtime, Minecraft: hearthside.NewSystemdController(),
		AppSecrets: appSecretController{store: appsecrets.Store{Root: cfg.AppSecretRoot}, runtime: runtime},
		AppBackup: appBackupController{secrets: appsecrets.Store{Root: cfg.AppSecretRoot}, api: appbackup.AppBackupAPI{Manager: appbackup.Manager{
			Apps: snapshotAppReader{databasePath: cfg.DatabasePath}, Executor: compose.ExecRunner{}, ComposeBin: cfg.ComposeBinary,
			ProjectRoot: cfg.ProjectRoot, ComposePolicy: runtime.Policy, Egress: runtime.Egress, Recipients: loadBackupRecipients(), SigningKey: loadBackupSigningKey(),
		}, BackupRoot: loadBackupRoot(), JournalDir: appbackup.DefaultAppBackupJournalDir}}, MaintenanceLockPath: appbackup.DefaultMaintenanceLockPath}
	transferPrivateKey, transferPublicKey, transferKeyErr := minecraftremote.LoadMinecraftTransferSigningKeyPair(
		minecraftremote.DefaultMinecraftTransferSigningPrivateKey, minecraftremote.DefaultMinecraftTransferSigningPublicKey)
	var transferSigner *transferManifestSigner
	if transferKeyErr != nil {
		logger.Warn("Minecraft transfer-manifest signing is disabled because its key pair is unavailable")
	} else {
		transferSigner = &transferManifestSigner{privateKey: transferPrivateKey}
		server.MinecraftTransferSigner = transferSigner
		server.MinecraftTransferSigningPublicKey = transferPublicKey
		ageRecipient, ageErr := minecraftremote.LoadMinecraftTransferAgeRecipient(minecraftremote.DefaultMinecraftTransferAgeIdentity)
		if ageErr != nil {
			logger.Info("remote Minecraft returns to this HomeOS host are disabled until its age recipient is provisioned")
		} else {
			binding, bindingErr := minecraftremote.NewAgeRecipientBinding("homeos", ageRecipient.KeyID, ageRecipient.Recipient, transferPublicKey)
			if bindingErr == nil {
				bindingSignature, signingErr := transferSigner.SignMinecraftAgeRecipientBinding(ctx, binding)
				if signingErr == nil {
					server.MinecraftTransferAgeBinding = &binding
					server.MinecraftTransferAgeBindingSignature = bindingSignature
				} else {
					logger.Warn("remote Minecraft return-recipient binding is disabled because it could not be signed")
				}
			} else {
				logger.Warn("remote Minecraft return-recipient binding is disabled because its public identity is invalid")
			}
		}
	}
	logger.Info("homeos host helper starting", "socket_path", cfg.SocketPath, "state_dir", cfg.StateDir, "caller_uid", cfg.AllowedClientUID)
	results := make(chan error, 2)
	go func() { results <- server.Serve(ctx) }()
	if runnerUser, lookupErr := user.Lookup("homeos-minecraft-runner"); lookupErr == nil {
		runnerUID, uidErr := strconv.ParseUint(runnerUser.Uid, 10, 32)
		runnerGID, gidErr := strconv.ParseUint(runnerUser.Gid, 10, 32)
		if uidErr != nil || gidErr != nil || runnerUID == 0 || runnerGID == 0 {
			if transferSigner != nil {
				transferSigner.clear()
			}
			stop()
			logger.Error("HomeOS runner identity is invalid for the guarded stop socket")
			os.Exit(2)
		}
		gateServer := runnergate.Server{SocketPath: runnergate.DefaultSocketPath, TrustPath: runnertrust.DefaultPinPath,
			AllowedUID: uint32(runnerUID), AllowedGID: uint32(runnerGID), Controller: hearthside.NewSystemdController()}
		go func() { results <- gateServer.Serve(ctx) }()
	} else {
		logger.Warn("HomeOS runner account is absent; remote-stop socket is disabled")
	}
	err = <-results
	stop()
	if transferSigner != nil {
		transferSigner.clear()
	}
	if err != nil {
		logger.Error("homeos host helper stopped with an error", "error", err)
		os.Exit(1)
	}
	logger.Info("homeos host helper stopped")
}

type transferManifestSigner struct {
	mu         sync.RWMutex
	privateKey ed25519.PrivateKey
}

func (s *transferManifestSigner) SignMinecraftTransferManifest(_ context.Context, transfer minecraftremote.TransferManifest) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.privateKey) != ed25519.PrivateKeySize {
		return "", errors.New("Minecraft transfer signing key is unavailable")
	}
	return minecraftremote.SignTransferManifest(transfer, s.privateKey)
}

func (s *transferManifestSigner) SignMinecraftAgeRecipientBinding(_ context.Context, binding minecraftremote.AgeRecipientBinding) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.privateKey) != ed25519.PrivateKeySize {
		return "", errors.New("Minecraft transfer signing key is unavailable")
	}
	return minecraftremote.SignAgeRecipientBinding(binding, s.privateKey)
}

func (s *transferManifestSigner) clear() {
	s.mu.Lock()
	clear(s.privateKey)
	s.privateKey = nil
	s.mu.Unlock()
}

type appSecretController struct {
	store   appsecrets.Store
	runtime compose.Runner
}

func (c appSecretController) WriteAppSecret(ctx context.Context, app manifest.Manifest, name string, value []byte, remove, restart bool) (hostrpc.AppSecretMutationResult, error) {
	if remove {
		isSet, err := c.store.IsSet(app.AppID, name)
		if err != nil {
			return hostrpc.AppSecretMutationResult{}, err
		}
		if !isSet {
			return hostrpc.AppSecretMutationResult{Set: false, Runtime: "unchanged"}, nil
		}
		if err := c.runtime.ApplySecretChange(ctx, app, name, true, true); err != nil {
			return hostrpc.AppSecretMutationResult{Set: true, Runtime: "restart-required"}, nil
		}
		if err := c.store.Delete(app.AppID, name); err != nil {
			return hostrpc.AppSecretMutationResult{}, err
		}
		return hostrpc.AppSecretMutationResult{Set: false, Runtime: "services-stopped"}, nil
	}
	// A file-backed secret is an inode bind mount. Stop consumers before the
	// atomic replacement, then bring them back only if HomeOS recorded them as
	// running. This also handles a stale running container after a failed job.
	if err := c.runtime.ApplySecretChange(ctx, app, name, true, true); err != nil {
		return hostrpc.AppSecretMutationResult{}, err
	}
	if err := c.store.Set(app.AppID, name, value); err != nil {
		return hostrpc.AppSecretMutationResult{Set: false, Runtime: "services-stopped"}, err
	}
	if err := c.runtime.ApplySecretChange(ctx, app, name, false, restart); err != nil {
		return hostrpc.AppSecretMutationResult{Set: true, Runtime: "restart-required"}, nil
	}
	runtime := "unchanged"
	if restart {
		runtime = "services-restarted"
	} else {
		runtime = "services-stopped"
	}
	return hostrpc.AppSecretMutationResult{Set: true, Runtime: runtime}, nil
}

func loadBackupRoot() string {
	config, err := appbackup.LoadScheduleConfig(appbackup.DefaultScheduleConfigPath)
	if err != nil {
		return ""
	}
	return config.BackupRoot
}

func loadBackupRecipients() []string {
	config, err := appbackup.LoadScheduleConfig(appbackup.DefaultScheduleConfigPath)
	if err != nil {
		return nil
	}
	recipients, err := appbackup.LoadRecipientStrings(config.RecipientFile)
	if err != nil {
		return nil
	}
	return recipients
}

func loadBackupSigningKey() ed25519.PrivateKey {
	key, err := appbackup.LoadSigningPrivateKey(appbackup.DefaultSigningKeyPath)
	if err != nil {
		return nil
	}
	return key
}

type appBackupController struct {
	api     appbackup.AppBackupAPI
	secrets appsecrets.Store
}

func (c appBackupController) ResolveAppWebEndpoint(ctx context.Context, app manifest.Manifest) (hostrpc.AppWebEndpoint, error) {
	address, err := c.api.Manager.ResolveWebEndpoint(ctx, app)
	if err != nil {
		return hostrpc.AppWebEndpoint{}, err
	}
	digest, err := app.Digest()
	port, portOK := app.WebPort()
	if err != nil || !portOK {
		return hostrpc.AppWebEndpoint{}, errors.New("app web endpoint manifest is invalid")
	}
	return hostrpc.AppWebEndpoint{AppID: app.AppID, ManifestDigest: digest, Address: address, Port: port}, nil
}

func (c appBackupController) CreateAppBackup(ctx context.Context, app manifest.Manifest, jobID string) (hostrpc.AppBackupResult, error) {
	result, err := c.api.CreateAppBackup(ctx, app, jobID)
	return hostrpc.AppBackupResult{BackupID: result.BackupID, SigningKeyID: result.SigningKeyID}, err
}

func (c appBackupController) ReadAppBackupJournal(ctx context.Context, app manifest.Manifest, jobID string) (hostrpc.AppBackupJournalResult, error) {
	result, err := c.api.ReadAppBackupJournal(ctx, app, jobID)
	converted := hostrpc.AppBackupJournalResult{State: result.State}
	if result.Result != nil {
		converted.Result = &hostrpc.AppBackupResult{BackupID: result.Result.BackupID, SigningKeyID: result.Result.SigningKeyID}
	}
	return converted, err
}

func (c appBackupController) ReadAppStorage(ctx context.Context, app manifest.Manifest) (hostrpc.AppStorageInventory, error) {
	observations, err := c.api.Manager.ObserveStorage(ctx, app)
	if err != nil {
		return hostrpc.AppStorageInventory{}, err
	}
	digest, err := app.Digest()
	if err != nil {
		return hostrpc.AppStorageInventory{}, errors.New("app storage manifest digest is unavailable")
	}
	volumes := make([]hostrpc.AppStorageObservation, 0, len(observations))
	for _, observation := range observations {
		volumes = append(volumes, hostrpc.AppStorageObservation{Volume: observation.Volume, Status: observation.Status})
	}
	secretNames := make(map[string]struct{})
	for _, service := range app.Services {
		for _, name := range service.Secrets {
			secretNames[name] = struct{}{}
		}
	}
	orderedSecrets := make([]string, 0, len(secretNames))
	for name := range secretNames {
		orderedSecrets = append(orderedSecrets, name)
	}
	sort.Strings(orderedSecrets)
	if len(orderedSecrets) > 128 {
		return hostrpc.AppStorageInventory{}, errors.New("app secret inventory exceeds the supported limit")
	}
	secrets := make([]hostrpc.AppSecretObservation, 0, len(orderedSecrets))
	for _, name := range orderedSecrets {
		set, err := c.secrets.Presence(app.AppID, name)
		if err != nil {
			return hostrpc.AppStorageInventory{}, errors.New("app secret inventory is unsafe")
		}
		status := "unset"
		if set {
			status = "set"
		}
		secrets = append(secrets, hostrpc.AppSecretObservation{Secret: name, Status: status})
	}
	return hostrpc.AppStorageInventory{AppID: app.AppID, ManifestDigest: digest, ObservedAt: time.Now().UTC(), Volumes: volumes, Secrets: secrets}, nil
}

type snapshotAppReader struct{ databasePath string }

func (r snapshotAppReader) GetApp(ctx context.Context, appID string) (store.App, error) {
	if !filepath.IsAbs(r.databasePath) || filepath.Clean(r.databasePath) != r.databasePath {
		return store.App{}, errors.New("HomeOS database path is invalid")
	}
	directory, err := os.MkdirTemp("", "homeos-appbackup-api-")
	if err != nil {
		return store.App{}, errors.New("could not create private metadata snapshot directory")
	}
	defer os.RemoveAll(directory)
	if err := os.Chmod(directory, 0o700); err != nil {
		return store.App{}, err
	}
	snapshot := filepath.Join(directory, "metadata.db")
	command := exec.CommandContext(ctx, "/usr/lib/homeos/homeos-db-backup", "--database", r.databasePath, "--output", snapshot)
	if output, err := command.CombinedOutput(); err != nil {
		return store.App{}, errors.New("could not create consistent HomeOS metadata snapshot: " + string(output))
	}
	database, err := store.Open(ctx, snapshot)
	if err != nil {
		return store.App{}, errors.New("could not open HomeOS metadata snapshot")
	}
	defer database.Close()
	return database.GetApp(ctx, appID)
}
