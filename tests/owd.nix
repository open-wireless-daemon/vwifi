{ owdSrc ? ../../owd, ellSrc ? ../../ell, series ? "7.3" }:
let
  ci = owdSrc + "/.github/nix";
  pkgs = import (builtins.fetchTarball
    (builtins.fromJSON (builtins.readFile (ci + "/nixpkgs.json")))) {
    config = {};
    overlays = [];
  };
  inherit (pkgs) lib;
  inherit (import ci { inherit owdSrc ellSrc series; }) kernels owd;
  inherit (kernels) kernel;
  module = pkgs.stdenv.mkDerivation {
    name = "vwifi-${kernel.version}";
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [ ../Makefile ../vwifi.c ];
    };
    nativeBuildInputs = kernel.moduleBuildDependencies;
    dontPatchELF = true;
    hardeningDisable = [ "all" ];
    makeFlags = [ "KDIR=${kernel.dev}/lib/modules/${kernel.modDirVersion}/build" ];
    buildFlags = [ "kmod" ];
    installPhase = ''
      install -Dm644 vwifi.ko "$out/vwifi.ko"
    '';
  };
  peers = import (ci + "/peers.nix") {
    inherit pkgs;
    hostapdConfig = builtins.path { path = "${owdSrc}/doc/hostapd.config"; };
  };
  test = pkgs.testers.runNixOSTest {
    name = "vwifi-owd-${series}";
    globalTimeout = 180;
    nodes.machine = {
      boot.kernelPackages = pkgs.linuxPackagesFor kernel;
      environment.etc."vwifi.ko".source = "${module}/vwifi.ko";
      boot.kernelModules = [ "af_alg" "algif_hash" "algif_skcipher" "algif_aead" ];
      hardware.firmware = [ pkgs.wireless-regdb ];
      networking.useDHCP = false;
      networking.firewall.enable = false;
      virtualisation = {
        cores = 2;
        memorySize = 1024;
        qemu.networkingOptions = lib.mkForce [ "-nic none" ];
        vlans = lib.mkForce [];
      };
      environment.systemPackages = [ owd peers pkgs.iw ];
      services.dbus.packages = [ owd ];
      systemd.services.owd = {
        serviceConfig = {
          ExecStart = "${owd}/libexec/iwd -d -i vw1";
          StateDirectory = "iwd";
        };
      };
      systemd.services.owd-adhoc.serviceConfig = {
        ExecStart = "${owd}/libexec/iwd -d -i vw0,vw1";
        StateDirectory = "iwd";
      };
      system.stateVersion = "26.05";
    };
    testScript = lib.concatMapStringsSep "\n" builtins.readFile [
      ./owd.py
      ./namespaces.py
      ./adhoc.py
      ./mgmt.py
    ];
  };
in {
  inherit module owd;
  inherit test;
  inherit (test) driver;
}
