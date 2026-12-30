# Check the same kernel releases as OWD without needing either userspace tree.
{ series ? "7.3", cc ? "gcc" }:
let
  pkgs = import (builtins.fetchTarball {
    url = "https://releases.nixos.org/nixos/26.11/nixos-26.11.1731.4d32be5ef474/nixexprs.tar.xz";
    sha256 = "1vc0rsvc93n5rj6li0q8yhypzl4shaq663n3hnii99n0ps9w8scs";
  }) { config = {}; overlays = []; };
  inherit (pkgs) lib;
  kernel = pkgs.linuxKernel.kernels."linux_${lib.replaceStrings [ "." ] [ "_" ] series}";
  kdir = "${kernel.dev}/lib/modules/${kernel.modDirVersion}/build";
  clang = cc == "clang";
  tools = kernel.moduleBuildDependencies ++ lib.optionals clang [
    pkgs.llvmPackages.clang-unwrapped pkgs.llvmPackages.lld pkgs.llvmPackages.llvm
  ];
  flags = if clang then [
    "LLVM=1" "HOSTCC=gcc" "HOSTCXX=g++" "HOSTLD=ld"
  ] else kernel.commonMakeFlags;

  # The cached kernel was built with GCC. Let Kconfig probe Clang and
  # regenerate its compiler-specific flags before compiling the module.
  # Reuse the export list for modpost. This is a build check only.
  clangHeaders = pkgs.stdenv.mkDerivation {
    name = "linux-${kernel.version}-clang-headers";
    src = kernel.src;
    nativeBuildInputs = tools ++ (with pkgs; [ flex bison bc pkg-config perl python3 ]);
    buildInputs = with pkgs; [ openssl elfutils ];
    hardeningDisable = [ "all" ];
    buildPhase = ''
      patchShebangs scripts
      cp ${kdir}/.config .config
      chmod u+w .config
      # modules_prepare does not produce vmlinux or signing keys.
      scripts/config --disable DEBUG_INFO_BTF --disable MODULE_SIG \
        --disable GCC_PLUGINS
      make -j"$NIX_BUILD_CORES" ${lib.escapeShellArgs flags} olddefconfig modules_prepare
    '';
    installPhase = ''
      mkdir -p "$out"
      cp -a Makefile Kbuild Kconfig .config include scripts arch "$out"
      cp ${kdir}/{Module.symvers,System.map} "$out"
      if test -x tools/objtool/objtool; then
        install -D tools/objtool/objtool "$out/tools/objtool/objtool"
      fi
    '';
    dontFixup = true;
  };
in
assert builtins.elem cc [ "gcc" "clang" ];
pkgs.stdenv.mkDerivation {
  name = "vwifi-${kernel.version}-${cc}";
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [ ../Makefile ../vwifi.c ../sae/protocol.h ];
  };
  nativeBuildInputs = tools;
  hardeningDisable = [ "all" ];
  makeFlags = flags ++ [
    "-C" (if clang then clangHeaders else kdir)
    "M=$(PWD)" "KCFLAGS=-Werror"
  ];
  buildFlags = [ "modules" ];
  installTargets = [ "modules_install" ];
  # Keep NixOS's module certificate rule even when overriding the compiler.
  installFlags = [ "INSTALL_MOD_PATH=${placeholder "out"}" "DEPMOD=true" ]
    ++ lib.optionals clang (lib.filter (lib.hasPrefix "cmd_sign=") kernel.commonMakeFlags);
  postInstall = ''
    readelf -p .comment vwifi.o | grep -i '${cc}'
    find "$out" -name 'vwifi.ko*' | grep -v '\.cer$'
    find "$out" -name 'vwifi.ko.cer' -size +0 | grep .
  '';
}
