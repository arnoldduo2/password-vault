# Project Secrets Vault

This project is building a local Windows catalog for project credentials and API secrets on top of KeePassXC. The initial baseline is KeePassXC 2.8.0 at commit `1c2f23ef5914c0f442a00533def1689857afb5a7`. The `upstream` remote tracks the original project. Review upstream releases and security advisories before choosing each update. Preserve the upstream license and notices in [COPYING](../COPYING).

The stock CLI smoke tests check independent KDBX passwords, selected-field reads, and a binary attachment round trip using synthetic records. The approval component scopes successful unlock callbacks to one request, record, and action. The transient KDBX reader checks the encrypted vault's root UUID and the target entry UUID before returning one password field. Wiring these components into desktop authentication and building the catalog are upcoming work.

## Build the Windows baseline

Use the [upstream Windows instructions](https://github.com/keepassxreboot/keepassxc/wiki/Set-up-Build-Environment-on-Windows) for MSVC, Ninja, and vcpkg setup. Run from an x64 Developer PowerShell with CMake, Ninja, and CTest on PATH. The vcpkg port baseline is pinned in [vcpkg.json](../vcpkg.json).

```powershell
$agentrun = 'C:/Users/user/.agentrun/agentrun.py'
$python = 'C:/Python314/python.exe'
$toolchain = Join-Path $env:VCPKG_ROOT 'scripts/buildsystems/vcpkg.cmake'
$build = 'C:/path-without-spaces/build-vault-baseline'
$qrencode = Join-Path $build 'vcpkg_installed/x64-windows-release/lib/qrencode.lib'
& $python -I $agentrun run --timeout 14400 --stall 1200 -- cmake -S . -B $build -G Ninja -DCMAKE_BUILD_TYPE=Release "-DCMAKE_TOOLCHAIN_FILE=$toolchain" -DVCPKG_TARGET_TRIPLET=x64-windows-release -DVCPKG_HOST_TRIPLET=x64-windows-release "-DQRENCODE_LIBRARY_DEBUG=$qrencode" -DWITH_BUILD_QT=ON -DWITH_TESTS=ON -DKPXC_FEATURE_DOCS=OFF
& $python -I $agentrun run --timeout 7200 --stall 600 -- cmake --build $build --parallel 4
& $python -I $agentrun run -- ctest --test-dir $build --output-on-failure
```

Use a build directory without spaces. Botan 3.12.0's generated NMAKE rules split paths containing spaces. The source checkout can stay in the project folder. Run each step only after the previous one succeeds. If agentrun exits 75, collect its terminal result with `agentrun wait <ID>` before proceeding. For the smoke test, use the compiled CLI with its runtime DLLs available, or the verified upstream portable Windows release.

The QR-library override applies to this single-configuration Release build. KeePassXC's finder checks both library entries even though the build links only the Release library. If using an official prebuilt Qt SDK, set `WITH_BUILD_QT=OFF`, set `Qt6_DIR` to the SDK's `lib/cmake/Qt6` directory, and add its `bin` directory to PATH for testing.

For a local baseline bundle, install into an ignored build directory with `cmake --install` through agentrun. With the prebuilt Qt route, copy the required vcpkg runtime DLLs from `vcpkg_installed/x64-windows-release/bin` beside the executables. This build needed `botan-3.dll`, `minizip.dll`, `qrencode.dll`, `readline.dll`, and `z.dll`. Run the smoke tests against the staged CLI without extending PATH.

```powershell
$cli = 'C:/path/to/keepassxc-cli.exe'
& $python -I $agentrun run -- $python -I tests/projectvault/test_kdbx_isolation.py $cli
```

The approval lifecycle checks can run independently of Qt and KDBX dependencies.

```powershell
& $python -I $agentrun run -- cmake -S tests/projectvault -B build-project-vault-checks -G Ninja
& $python -I $agentrun run -- cmake --build build-project-vault-checks
& $python -I $agentrun run -- ctest --test-dir build-project-vault-checks --output-on-failure
```

## Integration points to review

- `src/core/Database.{h,cpp}` and `src/format/KdbxReader.{h,cpp}` own transient KDBX database access. Use the KDBX layer without putting managed payloads into an unlocked tab.
- `MainWindow` and `DatabaseTabWidget` own open and bulk export routes. `DatabaseWidget` owns preview, edit, history, copy and nested database actions. Test entry to managed payloads through all of these paths.
- `DatabaseOpenWidget` owns normal unlock and quick-unlock UI. `BrowserService` can select unlocked tabs. Review auto-type and SSH agent integrations as separate credential consumers.
- Add a desktop workflow test for switching between credentials during an approval. The current approval test covers request state in isolation. The native payload test covers transient reads and rejection of null keys, incorrect keys, unknown entry IDs, and replaced KDBX files.
