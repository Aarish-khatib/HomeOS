package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"syscall"
	"time"

	"homeos/internal/api"
	"homeos/internal/assistant"
	"homeos/internal/atlas/adsblol"
	"homeos/internal/atlas/aircraft"
	"homeos/internal/atlas/disasters"
	"homeos/internal/atlas/earthquakes"
	"homeos/internal/atlas/fires"
	"homeos/internal/atlas/firms"
	"homeos/internal/atlas/gdacs"
	"homeos/internal/atlas/usgs"
	"homeos/internal/auth"
	"homeos/internal/authz"
	"homeos/internal/bootstrap"
	"homeos/internal/camera/frigate"
	"homeos/internal/catalog"
	"homeos/internal/config"
	"homeos/internal/homeassistant"
	"homeos/internal/hostrpc"
	"homeos/internal/jobs"
	"homeos/internal/manifest"
	"homeos/internal/minecraft/hearthside"
	"homeos/internal/minecraft/packstore"
	"homeos/internal/minecraft/profile"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/monitor"
	"homeos/internal/store"
	"homeos/internal/voice/wyoming"
)

func main() {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		slog.Error("invalid configuration", "error", err)
		os.Exit(2)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	minecraftProfiles, profileErr := profile.Open(cfg.MinecraftInstancesDir)
	if profileErr != nil {
		logger.Warn("Minecraft instance metadata store is unavailable", "error", profileErr)
	}
	minecraftPackUploads, packUploadsErr := packstore.Open(cfg.MinecraftPackUploadsDir)
	if packUploadsErr != nil {
		logger.Warn("Minecraft pack upload storage is unavailable", "error", packUploadsErr)
	} else {
		defer func() {
			if err := minecraftPackUploads.Close(); err != nil {
				logger.Error("close Minecraft pack upload storage", "error", err)
			}
		}()
		if _, err := minecraftPackUploads.CleanupStaleTemps(24 * time.Hour); err != nil {
			logger.Warn("Minecraft pack upload temporary-file cleanup failed", "error", err)
		}
	}
	minecraftStatusReader, minecraftStatusErr := hearthside.NewReader(hearthside.DefaultAdapterPath)
	if minecraftStatusErr != nil {
		logger.Warn("read-only Hearthside status adapter is unavailable", "error", minecraftStatusErr)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	database, err := store.OpenHomeOS(context.Background(), cfg.DatabasePath)
	if err != nil {
		logger.Error("open HomeOS state store", "error", err)
		os.Exit(1)
	}
	defer func() {
		if err := database.Close(); err != nil {
			logger.Error("close HomeOS state store", "error", err)
		}
	}()
	if minecraftPackUploads != nil {
		go runMinecraftPackCleanup(ctx, logger, database, minecraftPackUploads)
	}
	workerLeaseSweeperDone := make(chan struct{})
	go func() {
		defer close(workerLeaseSweeperDone)
		runWorkerLeaseSweeper(ctx, logger, database)
	}()
	resourceSampler := &monitor.Sampler{Repository: database, Host: hostrpc.Client{SocketPath: cfg.SocketPath, Timeout: monitor.DefaultCallTimeout}}
	resourceSamplerDone := make(chan struct{})
	go func() {
		defer close(resourceSamplerDone)
		resourceSampler.Run(ctx, func(err error) {
			logger.Warn("resource history sample failed", "error", err)
		})
	}()
	interruptedPlans := 0
	for {
		count, recoveryErr := database.MarkInterruptedInstallPlansForReconciliation(context.Background(), 1000)
		if recoveryErr != nil {
			logger.Error("recover interrupted catalog install plans", "error", recoveryErr)
			os.Exit(1)
		}
		interruptedPlans += count
		if count < 1000 {
			break
		}
	}
	if interruptedPlans > 0 {
		logger.Warn("interrupted catalog install plans require operator reconciliation", "plan_count", interruptedPlans)
	}
	interruptedUpdates := 0
	for {
		count, recoveryErr := database.MarkInterruptedAppUpdatesForReconciliation(context.Background(), 1000)
		if recoveryErr != nil {
			logger.Error("recover interrupted app updates", "error", recoveryErr)
			os.Exit(1)
		}
		interruptedUpdates += count
		if count < 1000 {
			break
		}
	}
	if interruptedUpdates > 0 {
		logger.Warn("interrupted app updates require root-local reconciliation", "update_count", interruptedUpdates)
	}
	apps, err := database.ListApps(context.Background())
	if err != nil {
		logger.Error("load app records", "error", err)
		os.Exit(1)
	}
	bootstrapPath, created, bootstrapErr := bootstrap.EnsureOwnerToken(ctx, database, cfg.StateDir)
	if bootstrapErr != nil {
		logger.Error("first owner setup token is unavailable", "error", bootstrapErr)
	} else if created {
		logger.Warn("read the one-time first owner setup token from the protected local file", "path", bootstrapPath)
	}
	logger.Info("homeos control service starting", "api_bind", cfg.APIBind, "state_dir", cfg.StateDir, "app_count", len(apps))
	var server *http.Server
	atlasEarthquakeService, atlasErr := earthquakes.NewService(database, usgs.NewClient())
	if atlasErr != nil {
		logger.Warn("Atlas earthquake cache is unavailable", "error", atlasErr)
	}
	var atlasAircraftService *aircraft.Service
	if cfg.AtlasAircraftLatitude != nil && cfg.AtlasAircraftLongitude != nil && cfg.AtlasAircraftRadiusNM > 0 {
		atlasAircraftService, atlasErr = aircraft.NewService(database, adsblol.NewClient(), adsblol.Query{
			Latitude: *cfg.AtlasAircraftLatitude, Longitude: *cfg.AtlasAircraftLongitude, RadiusNM: cfg.AtlasAircraftRadiusNM,
		})
		if atlasErr != nil {
			logger.Warn("Atlas aircraft cache is unavailable", "error", atlasErr)
		}
	}
	var atlasFiresService *fires.Service
	if cfg.AtlasFIRMSMapKey != "" && cfg.AtlasFIRMSArea != nil {
		atlasFiresService, atlasErr = fires.NewService(database, firms.NewClient(), cfg.AtlasFIRMSMapKey, *cfg.AtlasFIRMSArea)
		if atlasErr != nil {
			logger.Warn("Atlas fire detection cache is unavailable", "error", atlasErr)
		}
	}
	var atlasDisastersService *disasters.Service
	if cfg.AtlasGDACSEnabled {
		atlasDisastersService, atlasErr = disasters.NewService(database, gdacs.NewClient())
		if atlasErr != nil {
			logger.Warn("Atlas global disaster feed is unavailable", "error", atlasErr)
		}
	}
	var privateCameraClient *frigate.Client
	if cfg.FrigateURL != "" {
		var frigateErr error
		privateCameraClient, frigateErr = frigate.NewClient(cfg.FrigateURL, cfg.FrigateUsername, cfg.FrigatePassword)
		if frigateErr != nil {
			logger.Warn("private Frigate camera service is unavailable", "error", frigateErr)
		}
	}
	var homeAssistantClient *homeassistant.Client
	if cfg.HomeAssistantURL != "" {
		homeAssistantClient, err = homeassistant.NewClientWithControl(cfg.HomeAssistantURL, cfg.HomeAssistantToken, cfg.HomeAssistantEntities,
			homeassistant.ControlConfig{Token: cfg.HomeAssistantControlToken, EntityIDs: cfg.HomeAssistantControlEntities})
		if err != nil {
			logger.Warn("Home Assistant integration is unavailable", "error", err)
		}
	}
	var listener net.Listener
	serveErrors := make(chan error, 1)
	if cfg.AuthConfigured() {
		identity, identityErr := auth.NewOIDC(ctx, auth.Config{
			Issuer: cfg.OIDCIssuer, ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret,
			RedirectURL: cfg.OIDCRedirectURL,
		})
		key, keyErr := auth.LoadSessionSigningKey(cfg.SessionKeyPath)
		if identityErr != nil || keyErr != nil {
			logger.Error("authenticated API is disabled", "identity_error", identityErr, "session_key_error", keyErr)
		} else {
			sessions, sessionErr := auth.NewSessionCodec(key)
			access, accessErr := authz.NewManager(database)
			jobManager, jobsErr := jobs.NewManager(database)
			if sessionErr != nil || accessErr != nil || jobsErr != nil {
				logger.Error("authenticated API is disabled", "session_error", sessionErr, "authorization_error", accessErr, "jobs_error", jobsErr)
			} else {
				host := hostrpc.Client{SocketPath: cfg.SocketPath, Timeout: 32 * time.Minute}
				var minecraftPlacementPrivateKey ed25519.PrivateKey
				var minecraftPlacementPublicKey ed25519.PublicKey
				transferTrust, transferPinErr := host.CallMinecraftTransferTrustPin(ctx, "")
				var minecraftTransferSigningPublicKey ed25519.PublicKey
				var minecraftTransferAgeBinding *minecraftremote.AgeRecipientBinding
				var minecraftTransferAgeBindingSignature string
				if transferPinErr != nil {
					logger.Info("Minecraft transfer-manifest verification is disabled until the root signing key pair is provisioned")
				} else {
					minecraftTransferSigningPublicKey = transferTrust.SigningPublicKey
					minecraftTransferAgeBinding = transferTrust.AgeRecipientBinding
					minecraftTransferAgeBindingSignature = transferTrust.AgeBindingSignature
					if minecraftTransferAgeBinding == nil {
						logger.Info("remote Minecraft returns to this HomeOS host remain disabled until its age recipient is provisioned")
					}
				}
				if signingGroup, groupErr := user.LookupGroup(minecraftremote.MinecraftPlacementSigningGroup); groupErr == nil {
					if signingGroupID, parseErr := strconv.ParseUint(signingGroup.Gid, 10, 32); parseErr == nil && signingGroupID > 0 {
						privateKey, publicKey, keyErr := minecraftremote.LoadMinecraftPlacementSigningKeyPair(
							minecraftremote.DefaultMinecraftPlacementSigningPrivateKey,
							minecraftremote.DefaultMinecraftPlacementSigningPublicKey, int(signingGroupID))
						if keyErr == nil {
							minecraftPlacementPrivateKey = privateKey
							minecraftPlacementPublicKey = publicKey
						} else {
							logger.Info("signed remote Minecraft stop is disabled until the placement signing key pair is provisioned")
						}
					} else {
						logger.Warn("Minecraft placement signing group ID is invalid; signed remote stop is disabled")
					}
				} else {
					logger.Info("Minecraft placement signing group is absent; signed remote stop is disabled")
				}
				defer clear(minecraftPlacementPrivateKey)
				executor := jobs.LifecycleExecutor{Manager: jobManager, Store: database, Host: host}
				engine, engineErr := jobs.NewEngine(jobManager, database, executor, 256)
				if engineErr != nil {
					logger.Error("authenticated API is disabled", "job_engine_error", engineErr)
				} else if catalogKeys, catalogErr := catalog.LoadTrustedKeys(cfg.CatalogKeysDir); catalogErr != nil {
					logger.Error("authenticated API is disabled", "catalog_trust_error", catalogErr)
				} else {
					catalogIndexes, indexErr := catalog.LoadAcceptedIndexes(context.Background(), cfg.CatalogCacheDir, catalogKeys, database, time.Now())
					if indexErr != nil {
						logger.Warn("cached catalog snapshots are unavailable", "catalog_error", indexErr)
					}
					planExecutor := jobs.InstallPlanExecutor{Store: database, Host: host, CacheDirectory: cfg.CatalogCacheDir, TrustedCatalogKeys: catalogKeys}
					planEngine, planEngineErr := jobs.NewInstallPlanEngine(database, planExecutor, 256)
					if planEngineErr != nil {
						logger.Error("authenticated API is disabled", "install_plan_engine_error", planEngineErr)
					} else {
						var localAssistant interface {
							Turn(context.Context, string, []assistant.Tool) (assistant.Result, error)
						}
						var documentationSearch assistant.KnowledgeSearcher
						var speechTranscriber wyoming.Transcriber
						if cfg.WyomingSTTAddress != "" {
							speechTranscriber, err = wyoming.NewClient(cfg.WyomingSTTAddress)
							if err != nil {
								logger.Warn("local speech transcription is disabled because its configuration is invalid", "error", err)
							}
						}
						if cfg.OllamaURL != "" {
							localAssistant, err = assistant.NewClient(cfg.OllamaURL, cfg.OllamaModel)
							if err != nil {
								logger.Warn("local assistant is disabled because its configuration is invalid", "error", err)
							} else if searcher, searchErr := assistant.NewDocumentationSearcher(); searchErr != nil {
								logger.Warn("local assistant documentation search is disabled because its packaged sources are unavailable", "error", searchErr)
							} else {
								documentationSearch = searcher
							}
						}
						var assistantService interface {
							Turn(context.Context, string, []assistant.Tool) (assistant.Result, error)
						} = localAssistant
						providerStore, providerStoreErr := assistant.NewProviderSettingsStore(cfg.StateDir)
						if providerStoreErr != nil {
							logger.Warn("assistant cloud provider settings are unavailable")
						} else if providerManager, providerManagerErr := assistant.NewProviderManager(localAssistant, providerStore); providerManagerErr != nil {
							logger.Warn("saved assistant cloud provider settings are invalid; local assistant remains available")
						} else {
							assistantService = providerManager
						}
						var minecraftTransferArtifacts store.MinecraftTransferArtifactWriter
						transferArtifactStore, transferArtifactErr := minecraftremote.OpenTransferArtifactStore()
						if transferArtifactErr != nil {
							logger.Warn("Minecraft runner transfer ingress is disabled because private artifact storage is unavailable")
						} else {
							minecraftTransferArtifacts = transferArtifactStore
							defer func() {
								if err := transferArtifactStore.Close(); err != nil {
									logger.Error("close Minecraft transfer artifact storage", "error", err)
								}
							}()
						}
						apiServer, apiErr := api.NewServer(api.Config{
							PublicOrigin: cfg.PublicOrigin, AppDomain: cfg.AppDomain, BootstrapTokenPath: filepath.Join(cfg.StateDir, "bootstrap-token"),
							CatalogCacheDir: cfg.CatalogCacheDir, CatalogIndexes: catalogIndexes,
							ResourceBudget: manifest.Resources{MaxMemoryMiB: cfg.MaxMemoryBytes / (1 << 20),
								MaxDiskMiB: cfg.MaxDiskBytes / (1 << 20), CPUCores: float64(goruntime.NumCPU())},
							TrustedCatalogKeys: catalogKeys, InstallPlanEngine: planEngine, HostCaller: host,
							MinecraftPlacementSigningPrivateKey:  minecraftPlacementPrivateKey,
							MinecraftPlacementSigningPublicKey:   minecraftPlacementPublicKey,
							MinecraftTransferSigningPublicKey:    minecraftTransferSigningPublicKey,
							MinecraftTransferAgeBinding:          minecraftTransferAgeBinding,
							MinecraftTransferAgeBindingSignature: minecraftTransferAgeBindingSignature,
							MinecraftStatusReader:                minecraftStatusReader, MinecraftProfiles: minecraftProfiles, MinecraftPackUploads: minecraftPackUploads,
							MinecraftTransferArtifacts: minecraftTransferArtifacts,
							AtlasEarthquakes:           atlasEarthquakeService,
							AtlasAircraft:              atlasAircraftService,
							AtlasFires:                 atlasFiresService,
							AtlasDisasters:             atlasDisastersService,
							PrivateCameras:             privateCameraClient,
							HomeAssistant:              homeAssistantClient,
							Assistant:                  assistantService,
							DocumentationSearch:        documentationSearch,
							SpeechTranscriber:          speechTranscriber,
						}, database, identity, sessions, access, engine)
						clear(minecraftPlacementPrivateKey)
						clear(minecraftPlacementPublicKey)
						clear(minecraftTransferSigningPublicKey)
						if apiErr != nil {
							logger.Error("authenticated API is disabled", "api_error", apiErr)
						} else if err := engine.Start(ctx, 2); err != nil {
							logger.Error("authenticated API is disabled", "job_engine_start_error", err)
						} else if err := planEngine.Start(ctx, 1); err != nil {
							logger.Error("authenticated API is disabled", "install_plan_engine_start_error", err)
						} else {
							server = &http.Server{Addr: cfg.APIBind, Handler: apiServer.Handler(), ReadHeaderTimeout: 5 * time.Second,
								IdleTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10}
							server.RegisterOnShutdown(apiServer.Close)
							listener, err = net.Listen("tcp", cfg.APIBind)
							if err != nil {
								logger.Error("authenticated API listener could not start", "error", err)
								server = nil
							} else {
								go func() {
									if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
										serveErrors <- err
									}
								}()
								if atlasEarthquakeService != nil {
									go atlasEarthquakeService.Run(ctx, func(err error) {
										logger.Warn("Atlas earthquake refresh failed", "error", err)
									})
								}
								if atlasAircraftService != nil {
									go atlasAircraftService.Run(ctx, func(err error) {
										logger.Warn("Atlas aircraft refresh failed", "error", err)
									})
								}
								if atlasFiresService != nil {
									go atlasFiresService.Run(ctx, func(err error) {
										logger.Warn("Atlas fire detection refresh failed", "error", err)
									})
								}
								if atlasDisastersService != nil {
									go atlasDisastersService.Run(ctx, func(err error) {
										logger.Warn("Atlas global disaster refresh failed", "error", err)
									})
								}
								logger.Info("authenticated API listening on loopback", "api_bind", cfg.APIBind)
							}
						}
					}
				}
			}
		}
	} else {
		logger.Warn("API listener is disabled until OIDC and session signing are configured")
	}
	select {
	case <-ctx.Done():
	case serveErr := <-serveErrors:
		logger.Error("API listener stopped", "error", serveErr)
		stop()
	}
	if server != nil {
		defer server.Close()
		shutdownContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownContext); err != nil {
			logger.Error("API shutdown did not complete cleanly", "error", err)
		}
	}
	<-resourceSamplerDone
	<-workerLeaseSweeperDone
	<-ctx.Done()
	logger.Info("homeos control service stopped")
}

func runMinecraftPackCleanup(ctx context.Context, logger *slog.Logger, database *store.Store, uploads *packstore.Store) {
	cleanup := func() {
		removed, err := database.CleanupExpiredMinecraftPackResources(ctx, time.Now().UTC())
		if err != nil {
			logger.Warn("expired Minecraft pack resource cleanup failed", "error", err)
			return
		}
		for _, id := range removed.UploadIDs {
			if err := uploads.Delete(id); err != nil {
				logger.Warn("expired Minecraft pack archive cleanup failed", "upload_id", id, "error", err)
			}
		}
		if _, err := uploads.CleanupUnreferenced(removed.RetainedUploadIDs, 24*time.Hour); err != nil {
			logger.Warn("orphaned Minecraft pack archive cleanup failed", "error", err)
		}
	}
	cleanup()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cleanup()
		}
	}
}
