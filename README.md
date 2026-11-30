# yaap-houji

Region-agnostic **Bring-Your-Own-Firmware (BYOF)** **YAAP 17 (Android 17, `seventeen`)** ROM adaptation patches, local manifest, multi-gate release auditor, and rootless interactive installer for **Xiaomi 14 (`houji` / `houjiin`, Snapdragon 8 Gen 3 `SM8650`)**.

> **Decoupled Kernel Architecture:** This repository focuses strictly on the Android 17 userspace, ROM adaptation, auditing, and flashing layers. For the companion ROM-agnostic kernel stack (`6.18` & `6.12` pure GKI 2.0 with `0` `kernel/common` patches & full OOT DDK sources, or `6.1` LTS), see **[`ninthcj/SM8650-houji`](https://github.com/ninthcj/SM8650-houji)**.

## Highlights

- **Region-Agnostic BYOF (`14` OS Partitions Only)**: Ships `boot`, `dtbo`, `init_boot`, `odm`, `product`, `recovery`, `system`, `system_dlkm`, `system_ext`, `vbmeta`, `vbmeta_system`, `vendor`, `vendor_boot`, `vendor_dlkm` with **zero radio/firmware partitions**. Works across CN (`23127PN0CC`) and Global/EEA/IN (`23127PN0CG`, `houji` / `houjiin`) on a matching HyperOS 3 (`OS3.0.x`) firmware baseline.
- **FOSS-First & Native microG**: Vanilla `vendor/microg` integration, pinned GrapheneOS `Vanadium`, `Aperture` multi-lens camera, `Seedvault` backup, official Vanilla `YASR` screen recorder & Calyx `TalkBack` accessibility reader, and `OpenEUICC` + `XiaomiEsimSwitcher` (enabled on Global SKU, masked on CN SKU), omitting `vendor/google/gms`, `vendor/google/pixel`, Google Hotword, SoterService, and `ImsServiceEntitlement`.
- **EROFS (`lz4hc,9`), Rust Binder, 64KB `mTHP`, Linux `6.13+`/`6.15+` SELinux & Full Xiaomi 14 Hardware Parity**: Read-only dynamic OS partitions built with EROFS + block deduplication, dead vendor daemon pruning, memory-safe Android 17 **`Rust Binder` (`binder.impl=rust`)** activation, **ARM64 64KB Contiguous-PTE `mTHP`** (`hugepages-64kB=always`, `defrag=never` post-`post_boot.sh`), strict `allowxperm ... nlmsg` SELinux wiring for Qualcomm cellular/IPA/IMS daemons (`ipacm`, `nicmd`, `shsusrd`, `cnd`, `ims_service`) plus Linux `6.15+` `system:firmware_load` & `/odm/firmware` (`vendor_firmware_file`) wiring for direct kernel firmware loading on GKI `6.18`, **multi-band GNSS AIDL V3** (`GPS L1+L5`, `BeiDou B1I+B1C+B2a`, `Galileo E1+E5a`, `QZSS L1+L5`, `GLONASS` + NFW SUPL/LPP attribution), **Dolby Spatial Audio (`Spatializer`)** with stereo speaker transaural + headphone binaural + head tracking, **Wi-Fi 7 (`802.11be`) STA & SoftAP + Wi-Fi RTT (`802.11mc/az`)**, **OMAPI `eSE`/`UICC` + 5G SA/NSA eUICC capabilities**, real-time Gaussian blur, `IHealth` V5 with **80% PMIC bypass charging** (`night_charging`) + SOH, **10W Wireless PowerShare**, and **90W fast charge** SELinux wiring.
- **Safety-First Auditor & Installer**: `verify-preflight.py` source gate, `verify-release.py` target-files/OTA auditor, `package-release.py`, interactive physical `--firmware` confirmation in Recovery, and rootless two-phase `flash.sh` (`wipe-super` + resumable `sideload`).

> **Note:** Personal engineering repository shared **as-is** (`rootless`, FOSS-first). **Never relock your bootloader** when running custom-signed builds on Xiaomi hardware.

## Repository Layout

- `manifest/houji.xml` — `.repo/local_manifests/houji.xml` pinning YAAP 17, Xiaomi device/vendor/hardware/UAPI, QTI telephony (`LA.QSSI.16.0`), `vendor/microg`, and `Vanadium`.
- `patches/` & `apply-patches.sh` — Clean `git format-patch` series across the 8 adapted Android 17 repositories on branch `yaap-17`.
- `export-official-trees.py` — Exports standalone `seventeen` device/vendor trees (`device_xiaomi_houji`, `device_xiaomi_sm8650-common`, `vendor_xiaomi_houji`) and separated upstream PR patch series (`python3 -B ./export-official-trees.py --out-dir /tmp/yaap-official`).
- `docs/GKI_LTS_USERSPACE_GUIDE.md` — SELinux (`netlink_xperm`, `system:firmware_load`, `/odm/firmware`), `init`/`ueventd`, seccomp, and AVB descriptor-chain checklist for future GKI LTS upgrades.
- `verify-preflight.py`, `verify-release.py`, `build-copy-partitions.py`, `package-release.py`, `flash.sh` — Preflight checker, target-files/OTA auditor, signed A/B firmware-alignment zip builder (`copy-partitions-houji.zip`), `dist/` publisher, and interactive rootless installer.

## Reproducing the Build (Native Rolling Arch Linux Host)

### 1. Prepare workspace & offline signing keys

Install rolling host dependencies via `pacman` (`base-devel git git-lfs repo android-tools android-udev clang llvm lld rust rust-src rust-bindgen jdk-openjdk python bc bison flex cpio lz4 zstd unzip zip xz rsync curl wget gnupg openssl jq ccache schedtool gperf inetutils patchelf pngcrush squashfs-tools mtools dosfstools e2fsprogs erofs-utils libelf elfutils pahole dtc kmod libxml2 libxslt fontconfig ttf-dejavu imagemagick libxcrypt-compat lib32-gcc-libs lib32-glibc lib32-ncurses lib32-readline lib32-zlib qemu-system-aarch64 aarch64-linux-gnu-gcc aarch64-linux-gnu-glibc`) and place offline AVB / Android release keys in `../keys/` (shared across ROM & kernel repos, never committed):

```bash
mkdir -p ../keys yaap preflight .ccache
# Generate AOSP releasekey, platform, shared, media, networkstack,
# nfc, bluetooth, sdk_sandbox, avb.pem, and APEX key pairs inside ../keys/
```

### 2. Sync YAAP 17, preflight-check inputs & apply adaptation patches

```bash
cd yaap
repo init -u https://github.com/yaap/manifest.git -b seventeen --git-lfs
mkdir -p .repo/local_manifests
cp ../manifest/houji.xml .repo/local_manifests/houji.xml
repo sync -c --no-tags --force-sync -j"$(nproc)"
repo forall -c 'git lfs pull' || true

python3 ../verify-preflight.py . > ../preflight/SYNCED_SOURCE_VERIFICATION.json
../apply-patches.sh
```

### 3. Build, audit & package YAAP 17

To bundle the latest verified Pure GKI 2.0 `6.18` kernel directly into the single OTA package (eliminating two-step kernel flashing), stage it before building:

```bash
python3 stage-gki-kernel.py --kernel-repo ../SM8650-houji
```

Symlink `../../keys/*` into `yaap/vendor/yaap/signing/keys/` (gitignored by `vendor/yaap/.gitignore` while preserving `BUILD`) so Soong signs images cleanly without dirtying `vendor/yaap`:

```bash
REPO_ROOT="$(pwd)"
ln -sfn "$REPO_ROOT/../keys/"* "$REPO_ROOT/yaap/vendor/yaap/signing/keys/"

cd "$REPO_ROOT/yaap"
export USE_CCACHE=1 CC_WRAPPER=/usr/bin/ccache CCACHE_DIR="$REPO_ROOT/.ccache"
source build/envsetup.sh
lunch yaap_houji-cp2a-user
m -j"$(nproc)" yaap otatools-package module-info sepolicy-analyze

OTA_ZIP=$(ls -1t "$REPO_ROOT/yaap/out/target/product/houji/YAAP-17-HOMEMADE-houji-"*.zip | head -n 1)
repo manifest -r > "$REPO_ROOT/preflight/FINAL_BUILD_MANIFEST.xml"
python3 "$REPO_ROOT/verify-release.py" \
  --rom-dir "$REPO_ROOT/yaap" \
  --product-out "$REPO_ROOT/yaap/out/target/product/houji" \
  --host-bin "$REPO_ROOT/yaap/out/host/linux-x86/bin" \
  --source-json "$REPO_ROOT/preflight/SYNCED_SOURCE_VERIFICATION.json" \
  --manifest-file "$REPO_ROOT/preflight/FINAL_BUILD_MANIFEST.xml" \
  --ota "$OTA_ZIP" \
  --target-files "$REPO_ROOT/yaap/out/target/product/houji/obj/PACKAGING/target_files_intermediates/yaap_houji-target_files" \
  --ota-cert "$REPO_ROOT/../keys/releasekey.x509.pem" \
  --avb-key "$REPO_ROOT/../keys/avb.pem" \
  --keys-dir "$REPO_ROOT/../keys" \
  --work-dir /tmp/verify-work \
  --output "$REPO_ROOT/preflight/FINAL_VERIFICATION.json"
python3 "$REPO_ROOT/build-copy-partitions.py" \
  --keys-dir "$REPO_ROOT/../keys" \
  --host-out "$REPO_ROOT/yaap/out/host/linux-x86" \
  --output /tmp/copy-partitions-houji.zip
rm -rf "$REPO_ROOT/dist"
python3 "$REPO_ROOT/package-release.py" \
  --product-out "$REPO_ROOT/yaap/out/target/product/houji" \
  --images-dir /tmp/verify-work/payload \
  --verification "$REPO_ROOT/preflight/FINAL_VERIFICATION.json" \
  --flash-script "$REPO_ROOT/flash.sh" \
  --copy-partitions /tmp/copy-partitions-houji.zip \
  --dist "$REPO_ROOT/dist"
```

### 4. Flash YAAP 17 & pair with `6.18` (or `6.12` / `6.1`) kernel

1. **First-time clean install** (two-phase `flash.sh` workflow):
   - Phase 1 (bootloader `fastboot`): `./dist/flash.sh flash` — flashes the 7 bootstrap partitions (`boot`, `init_boot`, `vendor_boot`, `dtbo`, `vbmeta`, `vbmeta_system`, `recovery`) and runs `wipe-super`.
   - Reboot into Recovery, run **Factory reset -> Format data/factory reset**, then select **Apply update -> Apply from ADB**.
   - Phase 2 (Recovery ADB): `./dist/flash.sh sideload` — automatically sideloads the signed `copy-partitions-houji.zip` A/B firmware-alignment helper followed by `YAAP-17-*.zip`.
   - *(For dirty upgrades on an existing YAAP 17 install, boot into Recovery -> **Apply from ADB** and run `adb sideload ./dist/YAAP-17-*.zip` directly.)*
2. **Pair with the companion `6.18.39` pure GKI 2.0 kernel** from [`ninthcj/SM8650-houji`](https://github.com/ninthcj/SM8650-houji) **after** the OTA zip has been installed onto the active slot (passing `--images-dir ../SM8650-houji/out-6.18/images` from a source build, or `--images-dir ../SM8650-houji/golden-6.18-working` if using a local prebuilt bundle):
   ```bash
   python3 ../SM8650-houji/flash-images-6.18.py --images-dir ../SM8650-houji/out-6.18/images
   ```
   Or manually via `fastboot`:
   ```bash
   # In bootloader fastboot:
   for p in boot dtbo init_boot vendor_boot recovery vbmeta_system vbmeta; do
     fastboot --disable-super-optimization flash "$p" ../SM8650-houji/out-6.18/images/"$p".img
   done
   # Enter userspace fastbootd for logical DLKM partitions:
   fastboot reboot fastboot
   for p in system_dlkm vendor_dlkm vbmeta_system vbmeta; do
     fastboot --disable-super-optimization flash "$p" ../SM8650-houji/out-6.18/images/"$p".img
   done
   fastboot reboot
   ```
- **Linux Host Tip (ASMedia ASM4242 USB4 controllers):** Prefer a native SoC USB-A/USB-C port if ADB disconnects mid-transfer during `adb sideload`.
