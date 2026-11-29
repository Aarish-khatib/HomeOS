package deploy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func readContractFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func TestAppEgressSystemdAndDebPackagingContract(t *testing.T) {
	base := filepath.Join("systemd")
	egress := readContractFile(t, filepath.Join(base, "homeos-app-egress.service"))
	dockerDropIn := readContractFile(t, filepath.Join(base, "docker.service.d", "homeos-app-egress.conf"))
	host := readContractFile(t, filepath.Join(base, "homeos-host.service"))
	build := readContractFile(t, "build-deb.sh")

	for _, required := range []string{
		"ExecStart=/usr/lib/homeos/homeos-app-egress",
		"StateDirectory=homeos-app-egress",
		"StateDirectoryMode=0700",
		"RuntimeDirectoryMode=0750",
		"AmbientCapabilities=CAP_NET_ADMIN",
		"CapabilityBoundingSet=CAP_NET_ADMIN",
		"RestrictAddressFamilies=AF_UNIX AF_NETLINK",
	} {
		if !strings.Contains(egress, required) {
			t.Errorf("egress unit missing %q", required)
		}
	}
	if strings.Contains(egress, "docker.sock") {
		t.Fatal("egress service must not receive Docker socket access")
	}
	if !strings.Contains(dockerDropIn, "Requires=homeos-app-egress.service") || !strings.Contains(dockerDropIn, "After=homeos-app-egress.service") {
		t.Fatal("Docker drop-in must require and order after the egress service")
	}
	if !strings.Contains(host, "homeos-app-egress.service") || !strings.Contains(host, "homeos-app-egress-control") {
		t.Fatal("host helper must depend on the egress service and join its control group")
	}
	if !strings.Contains(host, "CapabilityBoundingSet=\n") {
		t.Fatal("host helper capability boundary must remain empty")
	}
	if !strings.Contains(host, "RuntimeDirectory=homeos homeos-minecraft-runner-stop") || !strings.Contains(host, "RuntimeDirectoryMode=0750") {
		t.Fatal("host helper must create the protected remote-stop socket directory before sandbox setup")
	}
	for _, required := range []string{
		"./cmd/homeos-app-egress",
		"homeos-app-egress.service",
		"docker.service.d/homeos-app-egress.conf",
		"addgroup --system homeos-app-egress-control",
		"/var/lib/homeos-app-egress",
		"install -d -o root -g root -m 0700 /var/lib/homeos-app-egress",
		`cat "$script_dir/egress_preflight.py" >> "$root/DEBIAN/preinst"`,
		"nftables",
	} {
		if !strings.Contains(build, required) {
			t.Errorf("Debian package builder missing %q", required)
		}
	}
	preflight, err := os.ReadFile(filepath.Join("..", "deploy", "egress_preflight.py"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"verify_registry_coverage",
		"Docker contains HomeOS networks absent from the policy registry",
		"observed IPAM differs from its registry assignment",
	} {
		if !strings.Contains(string(preflight), required) {
			t.Errorf("egress preflight missing %q", required)
		}
	}
}

func TestMinecraftRunnerSystemdAndDebPackagingContract(t *testing.T) {
	base := filepath.Join("systemd")
	runner := readContractFile(t, filepath.Join(base, "homeos-minecraft-runner.service"))
	stageTarget := readContractFile(t, filepath.Join(base, "homeos-minecraft-stage-target@.service"))
	build := readContractFile(t, "build-deb.sh")

	for _, required := range []string{
		"User=homeos-minecraft-runner",
		"Group=homeos-minecraft-runner",
		"EnvironmentFile=-/etc/homeos/homeos-minecraft-runner.env",
		"ExecStart=/usr/lib/homeos/homeos-minecraft-runner run --state-dir /var/lib/homeos-minecraft-runner",
		"ConditionPathExists=/var/lib/homeos-minecraft-runner/identity.json",
		"NoNewPrivileges=true",
		"CapabilityBoundingSet=\n",
		"AmbientCapabilities=\n",
		"ProtectSystem=strict",
		"RestrictSUIDSGID=true",
		"RestrictNamespaces=true",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		"InaccessiblePaths=/run/homeos /run/minecraft-server-kit-control /run/docker.sock /var/run/docker.sock",
		"ReadOnlyPaths=/var/lib/homeos-minecraft-runner",
		"ReadWritePaths=/run/homeos-minecraft-runner-stop /var/lib/homeos-minecraft-runner/transfers",
	} {
		if !strings.Contains(runner, required) {
			t.Errorf("Minecraft runner unit missing %q", required)
		}
	}
	if !strings.Contains(runner, "After=network-online.target homeos-host.service") || !strings.Contains(runner, "Wants=network-online.target homeos-host.service") {
		t.Fatal("Minecraft runner must start after the root stop-gate helper without requiring it")
	}
	readWriteDirectives := 0
	for _, line := range strings.Split(runner, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "ReadWritePaths=") {
			continue
		}
		readWriteDirectives++
		paths := strings.Fields(strings.TrimPrefix(trimmed, "ReadWritePaths="))
		if len(paths) != 2 || paths[0] != "/run/homeos-minecraft-runner-stop" ||
			paths[1] != "/var/lib/homeos-minecraft-runner/transfers" {
			t.Fatalf("runner writable paths must stay limited to the stop socket directory and transfer child, got %q", trimmed)
		}
	}
	if readWriteDirectives != 1 {
		t.Fatalf("runner must declare one exact ReadWritePaths directive, got %d", readWriteDirectives)
	}
	for _, required := range []string{
		"Type=oneshot",
		"After=network-online.target",
		"Wants=network-online.target",
		"User=homeos-minecraft-runner",
		"Group=homeos-minecraft-runner",
		"SupplementaryGroups=homeos-minecraft-runner-control",
		"ExecStart=/usr/lib/homeos/homeos-minecraft-runner stage-target-candidate --transfer-id %i --state-dir /var/lib/homeos-minecraft-runner",
		"TimeoutStartSec=6h",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		"ProtectSystem=strict",
		"ReadOnlyPaths=/var/lib/homeos-minecraft-runner",
		"ReadWritePaths=/var/lib/homeos-minecraft-runner/transfers",
	} {
		if !strings.Contains(stageTarget, required) {
			t.Errorf("target staging unit missing %q", required)
		}
	}
	for _, forbidden := range []string{"[Install]", "AmbientCapabilities=CAP_", "CapabilityBoundingSet=CAP_", "ReadWritePaths=/var/lib/homeos-minecraft-runner "} {
		if strings.Contains(stageTarget, forbidden) {
			t.Errorf("target staging unit contains forbidden setting %q", forbidden)
		}
	}
	for _, forbidden := range []string{"host.sock", "AmbientCapabilities=CAP_", "CapabilityBoundingSet=CAP_", "ReadWritePaths=/var/run/docker.sock", "BindReadOnlyPaths=/var/run/docker.sock"} {
		if strings.Contains(runner, forbidden) {
			t.Errorf("Minecraft runner unit grants or depends on forbidden capability %q", forbidden)
		}
	}
	for _, required := range []string{
		"homeos-minecraft-runner",
		"homeos-minecraft-runner.service",
		"homeos-minecraft-stage-target@.service",
		"homeos-minecraft-stage-target@*.service",
		"homeos_adapter/process_evidence.py",
		"-X homeos/internal/minecraft/runnernode.runnerBuildVersion=$version",
		"runner_env_file=/etc/homeos/homeos-minecraft-runner.env",
		"HOMEOS_MINECRAFT_PROFILE_ID=\\n",
		"stat -c %a \"$runner_env_file\"",
		"install -d -o root -g homeos-minecraft-runner -m 0750 \"$runner_state_dir\"",
		"runner_state_dir=/var/lib/homeos-minecraft-runner",
		"stat -c %a \"$runner_state_file\"",
		"stat -c %a \"$runner_state_dir\"",
		"runner_transfers_dir=\"$runner_state_dir/transfers\"",
		"Refusing a symlinked Minecraft runner transfers directory",
		"ensure_runner_transfers_dir \"$runner_state_dir\" \"$runner_uid\" \"$runner_gid\"",
		"install -d -o \"$runner_owner\" -g \"$runner_group\" -m 0700 \"$runner_transfers\"",
		"stat -c %u \"$runner_transfers\"",
		"stat -c %g \"$runner_transfers\"",
		"stat -c %a \"$runner_transfers\"",
		"install -d -o root -g homeos-minecraft-runner -m 0750 \"$runner_state_dir\"",
		"homeos-worker.service homeos-minecraft-runner.service 'homeos-minecraft-stage-target@*.service' homeos-app-egress.service",
	} {
		if !strings.Contains(build, required) {
			t.Errorf("Debian package builder missing runner contract %q", required)
		}
	}
	for _, required := range []string{
		"upgrade)",
		"systemctl is-active --quiet 'homeos-minecraft-stage-target@*.service'",
		"A Minecraft target candidate import is running. Wait for it to finish before upgrading HomeOS.",
		"systemctl stop homeos.service homeos-host.service homeos-worker.service homeos-minecraft-runner.service 'homeos-minecraft-stage-target@*.service' homeos-app-egress.service",
	} {
		if !strings.Contains(build, required) {
			t.Errorf("Debian lifecycle script is missing target-import safeguard %q", required)
		}
	}
}

func TestRunnerTransfersPackageDirectoryGuard(t *testing.T) {
	build := readContractFile(t, "build-deb.sh")
	const startMarker = "# BEGIN runner-transfers-dir helper"
	const endMarker = "# END runner-transfers-dir helper"
	start := strings.Index(build, startMarker)
	end := strings.Index(build, endMarker)
	if start < 0 || end <= start {
		t.Fatal("package postinst does not contain the marked transfers-directory guard")
	}
	helper := build[start+len(startMarker) : end]
	invoke := func(stateDir string) error {
		t.Helper()
		script := helper + "\nensure_runner_transfers_dir \"$1\" \"$(id -u)\" \"$(id -g)\" || exit $?\n" +
			"[ \"$(stat -c %u \"$1/transfers\")\" = \"$(id -u)\" ] && " +
			"[ \"$(stat -c %g \"$1/transfers\")\" = \"$(id -g)\" ] && " +
			"[ \"$(stat -c %a \"$1/transfers\")\" = 700 ]\n"
		command := exec.Command("bash", "-c", script, "runner-transfers-test", stateDir)
		if output, err := command.CombinedOutput(); err != nil {
			return fmt.Errorf("helper failed: %w: %s", err, strings.TrimSpace(string(output)))
		}
		return nil
	}

	t.Run("absent directory is created private", func(t *testing.T) {
		stateDir := t.TempDir()
		if err := invoke(stateDir); err != nil {
			t.Fatal(err)
		}
		transfers := filepath.Join(stateDir, "transfers")
		info, err := os.Lstat(transfers)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Fatalf("created transfers directory = %#v err=%v", info, err)
		}
	})

	t.Run("valid directory is accepted", func(t *testing.T) {
		stateDir := t.TempDir()
		transfers := filepath.Join(stateDir, "transfers")
		if err := os.Mkdir(transfers, 0700); err != nil {
			t.Fatal(err)
		}
		if err := invoke(stateDir); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("symlink is rejected without removal", func(t *testing.T) {
		stateDir := t.TempDir()
		target := t.TempDir()
		transfers := filepath.Join(stateDir, "transfers")
		if err := os.Symlink(target, transfers); err != nil {
			t.Fatal(err)
		}
		if err := invoke(stateDir); err == nil {
			t.Fatal("symlinked transfers directory was accepted")
		}
		info, err := os.Lstat(transfers)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("refusal changed the symlink: %#v err=%v", info, err)
		}
	})

	t.Run("wrong mode is rejected without repair", func(t *testing.T) {
		stateDir := t.TempDir()
		transfers := filepath.Join(stateDir, "transfers")
		if err := os.Mkdir(transfers, 0755); err != nil {
			t.Fatal(err)
		}
		if err := invoke(stateDir); err == nil {
			t.Fatal("world-readable transfers directory was accepted")
		}
		info, err := os.Stat(transfers)
		if err != nil || info.Mode().Perm() != 0755 {
			t.Fatalf("refusal altered the existing transfers directory mode: %#v err=%v", info, err)
		}
	})
}

func TestMinecraftPlacementSigningKeyAccessIsLimitedToHomeOSService(t *testing.T) {
	homeos := readContractFile(t, filepath.Join("systemd", "homeos.service"))
	host := readContractFile(t, filepath.Join("systemd", "homeos-host.service"))
	runner := readContractFile(t, filepath.Join("systemd", "homeos-minecraft-runner.service"))
	scheduler := readContractFile(t, filepath.Join("systemd", "homeos-app-backup-scheduled.service"))
	build := readContractFile(t, "build-deb.sh")
	if !strings.Contains(homeos, "SupplementaryGroups=homeos-mc-place-sign") {
		t.Fatal("only the HomeOS API service must receive the dedicated signing group")
	}
	for name, unit := range map[string]string{"homeos-host": host, "Minecraft runner": runner, "backup scheduler": scheduler} {
		if strings.Contains(unit, "homeos-mc-place-sign") {
			t.Errorf("%s received the placement signing group", name)
		}
	}
	for _, required := range []string{
		"homeos-minecraft-placement-keygen",
		"addgroup --system homeos-mc-place-sign",
		"placement_signing_members=$(getent group homeos-mc-place-sign | cut -d: -f4)",
		"The homeos-mc-place-sign group must not contain ordinary account members",
	} {
		if !strings.Contains(build, required) {
			t.Errorf("package builder is missing placement-key boundary %q", required)
		}
	}
}

func TestMinecraftTransferCacheParentIsPrivateAndUpgradeSafe(t *testing.T) {
	build := readContractFile(t, "build-deb.sh")
	for _, required := range []string{
		`minecraft_state_dir="$state_dir/minecraft"`,
		`install -d -o homeos -g homeos -m 0700 "$minecraft_state_dir"`,
		`Refusing a symlinked HomeOS Minecraft state directory`,
		`chmod g-s "$minecraft_state_dir"`,
	} {
		if !strings.Contains(build, required) {
			t.Errorf("package builder is missing Minecraft transfer-cache boundary %q", required)
		}
	}
}

func TestMinecraftRunnerPackageVerifierCoversBothArchitectures(t *testing.T) {
	verifier := readContractFile(t, "verify-runner-packages.sh")
	for _, required := range []string{
		"for architecture in amd64 arm64",
		"sha256sum -c",
		"dpkg-deb -f",
		"homeos-minecraft-runner.env",
		"readelf -h",
		"systemd-analyze --root=",
	} {
		if !strings.Contains(verifier, required) {
			t.Errorf("runner package verifier missing %q", required)
		}
	}
}
