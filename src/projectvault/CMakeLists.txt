# SPDX-License-Identifier: GPL-3.0-only

# The one place the Vaultwerk version lives. The setup executable and the signed update manifest must match it.
set(VAULTWERK_VERSION "1.4.0")

add_library(vaultwerk_ui STATIC
    AccessController.cpp
    AuditEngine.cpp
    AuditPage.cpp
    Authenticator.cpp
    BackupService.cpp
    BridgeProtocol.cpp
    BridgeServer.cpp
    BrowserAccess.cpp
    BrowserBroker.cpp
    BrowserLink.cpp
    BrowserPrompt.cpp
    BrowserRegistration.cpp
    CatalogStore.cpp
    CloudBackup.cpp
    CloudBackupTransfer.cpp
    DeviceProtection.cpp
    EnvLine.cpp
    GeneratorPage.cpp
    HelloProtection.cpp
    WindowsHelloProvider.cpp
    ImportDialog.cpp
    ImportParsers.cpp
    ImportService.cpp
    InspectorPane.cpp
    ItemListPane.cpp
    ItemTypes.cpp
    OverviewPage.cpp
    Navigation.cpp
    PayloadStore.cpp
    PaymentCompany.cpp
    PaymentData.cpp
    ProjectVaultWidget.cpp
    ProtectedClipboard.cpp
    RecordDialog.cpp
    SettingsPage.cpp
    SignInPolicy.cpp
    SiteMatch.cpp
    Toast.cpp
    UpdateCore.cpp
    UpdateDialog.cpp
    UpdateFetcher.cpp
    UpdateInstaller.cpp
    UpdateService.cpp
    Sidebar.cpp
    RunningInstance.cpp
    VaultFonts.cpp
    VaultIcons.cpp
    VaultSession.cpp
    ../gui/osutils/ScreenLockListener.cpp
    ../gui/osutils/ScreenLockListenerPrivate.cpp
    ../gui/osutils/winutils/ScreenLockListenerWin.cpp)
find_package(QREncode REQUIRED)
target_include_directories(vaultwerk_ui PRIVATE ${QRENCODE_INCLUDE_DIR})
target_link_libraries(vaultwerk_ui PUBLIC keepassxc_core Qt6::Widgets PRIVATE Qt6::Network ${QRENCODE_LIBRARY} Wtsapi32 User32 Crypt32 Dwmapi Advapi32)
# Windows Hello (C++/WinRT): the SDK library KeePassXC's own Hello support links.
target_link_libraries(vaultwerk_ui PRIVATE WindowsApp.lib)
target_compile_definitions(vaultwerk_ui PUBLIC VAULTWERK_VERSION="${VAULTWERK_VERSION}")
option(VAULTWERK_ENABLE_PROTECTED_CLIPBOARD "Protected clipboard Copy action (history/sync exclusion still needs a release check on Windows)" ON)
if(VAULTWERK_ENABLE_PROTECTED_CLIPBOARD)
    target_compile_definitions(vaultwerk_ui PRIVATE VAULTWERK_ENABLE_PROTECTED_CLIPBOARD)
endif()

qt_add_executable(vaultwerk WIN32 main.cpp vaultwerk.rc)
target_compile_features(vaultwerk PRIVATE cxx_std_20)
target_link_libraries(vaultwerk PRIVATE vaultwerk_ui Qt6::Network)
# The helper a browser starts to reach Vaultwerk. It lies beside vaultwerk.exe and links nothing of the vault.
add_executable(vaultwerk-bridge bridge/main.cpp BridgeProtocol.cpp)
target_compile_features(vaultwerk-bridge PRIVATE cxx_std_20)
target_link_libraries(vaultwerk-bridge PRIVATE Qt6::Core Qt6::Network Advapi32 User32)
# The owner's key and signing tool. It is not packaged: the application never links the signing code.
add_executable(vaultwerk-release releasetool.cpp UpdateCore.cpp UpdateSigning.cpp)
target_compile_features(vaultwerk-release PRIVATE cxx_std_20)
target_compile_definitions(vaultwerk-release PRIVATE VAULTWERK_VERSION="${VAULTWERK_VERSION}")
target_include_directories(vaultwerk-release PRIVATE ${BOTAN_INCLUDE_DIR})
target_link_libraries(vaultwerk-release PRIVATE Qt6::Core ${BOTAN_LIBRARIES})
qt_add_resources(vaultwerk_ui "vaultwerk_theme" PREFIX "/vaultwerk" FILES vaultwerk-light.qss vaultwerk-dark.qss vaultwerk.qss vaultwerk-logo.png)
qt_add_resources(vaultwerk_ui "vaultwerk_fonts" PREFIX "/vaultwerk" FILES
    fonts/SpaceGrotesk-Regular.ttf fonts/SpaceGrotesk-Medium.ttf fonts/SpaceGrotesk-Bold.ttf
    fonts/Geist-Regular.ttf fonts/Geist-Medium.ttf fonts/Geist-SemiBold.ttf fonts/Geist-Bold.ttf
    fonts/GeistMono-Regular.ttf fonts/GeistMono-Medium.ttf fonts/GeistMono-SemiBold.ttf)
