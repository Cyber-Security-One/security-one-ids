<?php

namespace Tests\Unit;

use App\Services\Ips\IpsConsoleProvisioner;
use Tests\TestCase;

class IpsConsoleProvisionerTest extends TestCase
{
    private string $dir;
    private string $binary = "MZ\x90\x00 pretend windows console";
    private array $fetched = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->dir = sys_get_temp_dir() . '/ips-console-' . bin2hex(random_bytes(4));
        mkdir($this->dir . '/dist', 0755, true);
        file_put_contents($this->dir . '/release.json', json_encode([
            'repo' => 'Cyber-Security-One/security-one-ids',
            'tag' => 'ipsconsole-v1.0.0',
            'assets' => [
                'windows-amd64' => ['name' => 'SecurityOneIPS-windows-amd64.exe', 'sha256' => hash('sha256', $this->binary)],
                'darwin-arm64' => ['name' => 'SecurityOneIPS-darwin-arm64', 'sha256' => hash('sha256', 'mac')],
            ],
        ]));
    }

    protected function tearDown(): void
    {
        exec('rm -rf ' . escapeshellarg($this->dir));
        parent::tearDown();
    }

    private function provisioner(string $os, string $machine, ?string $serve, array &$shortcuts = []): IpsConsoleProvisioner
    {
        return new IpsConsoleProvisioner(
            $this->dir,
            $os,
            $machine,
            function (string $url) use ($serve) {
                $this->fetched[] = $url;

                return $serve;
            },
            function (string $exe) use (&$shortcuts) {
                $shortcuts[] = $exe;
            },
        );
    }

    public function test_installs_the_pinned_asset_and_adds_the_startup_shortcut(): void
    {
        $shortcuts = [];
        $r = $this->provisioner('Windows', 'AMD64', $this->binary, $shortcuts)->ensure();

        $this->assertSame('installed', $r['status']);
        $this->assertSame($this->binary, file_get_contents($this->dir . '/dist/SecurityOneIPS-windows-amd64.exe'));
        $this->assertSame(['https://github.com/Cyber-Security-One/security-one-ids/releases/download/ipsconsole-v1.0.0/SecurityOneIPS-windows-amd64.exe'], $this->fetched);
        $this->assertCount(1, $shortcuts);
    }

    public function test_a_tampered_download_is_discarded(): void
    {
        $r = $this->provisioner('Windows', 'AMD64', $this->binary . 'evil')->ensure();

        $this->assertSame('hash_mismatch', $r['status']);
        $this->assertFileDoesNotExist($this->dir . '/dist/SecurityOneIPS-windows-amd64.exe');
        $this->assertSame([], glob($this->dir . '/dist/*.download'));
    }

    public function test_current_binary_is_not_downloaded_again(): void
    {
        file_put_contents($this->dir . '/dist/SecurityOneIPS-windows-amd64.exe', $this->binary);

        $this->assertSame('current', $this->provisioner('Windows', 'AMD64', 'unused')->ensure()['status']);
        $this->assertSame([], $this->fetched);
    }

    public function test_a_stale_binary_is_replaced(): void
    {
        file_put_contents($this->dir . '/dist/SecurityOneIPS-windows-amd64.exe', 'old version');

        $this->assertSame('installed', $this->provisioner('Windows', 'AMD64', $this->binary)->ensure()['status']);
    }

    public function test_failure_backs_off_instead_of_hammering_github(): void
    {
        $p = $this->provisioner('Windows', 'AMD64', null);

        $this->assertSame('download_failed', $p->ensure()['status']);
        $this->assertSame('backing_off', $p->ensure()['status']);
        $this->assertCount(1, $this->fetched);
    }

    public function test_platforms_without_a_console_or_asset(): void
    {
        $this->assertSame('not_applicable', $this->provisioner('Linux', 'aarch64', 'x')->ensure()['status']);
        $this->assertSame('no_pinned_asset', $this->provisioner('Darwin', 'x86_64', 'x')->ensure()['status']);
        $this->assertSame('darwin-arm64', $this->provisioner('Darwin', 'arm64', 'x')->platformKey());
        $this->assertSame([], $this->fetched);
    }

    public function test_hub_can_turn_it_off(): void
    {
        $r = $this->provisioner('Windows', 'AMD64', $this->binary)->ensure(['addons' => ['ips_console_autoinstall' => false]]);

        $this->assertSame('disabled_by_hub', $r['status']);
        $this->assertSame([], $this->fetched);
    }

    public function test_a_malformed_repo_in_release_json_is_refused(): void
    {
        file_put_contents($this->dir . '/release.json', json_encode(['repo' => 'evil.example/../x?', 'tag' => 't', 'assets' => []]));

        $this->assertSame('no_pinned_asset', $this->provisioner('Windows', 'AMD64', $this->binary)->ensure()['status']);
        $this->assertSame([], $this->fetched);
    }
}
