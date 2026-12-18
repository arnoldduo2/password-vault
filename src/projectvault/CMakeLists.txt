# SPDX-License-Identifier: GPL-3.0-only

add_library(vaultwerk_ui STATIC
    AccessController.cpp
    AuditEngine.cpp
    AuditPage.cpp
    Authenticator.cpp
    BackupService.cpp
    CatalogStore.cpp
    CloudBackup.cpp
    CloudBackupTransfer.cpp
    DeviceProtection.cpp
    EnvLine.cpp
    GeneratorPage.cpp
    InspectorPane.cpp
    ItemListPane.cpp
    OverviewPage.cpp
    Navigation.cpp
    PayloadStore.cpp
    ProjectVaultWidget.cpp
    ProtectedClipboard.cpp
    RecordDialog.cpp
    Sidebar.cpp
    VaultIcons.cpp
    ../gui/osutils/ScreenLockListener.cpp
    ../gui/osutils/ScreenLockListenerPrivate.cpp
    ../gui/osutils/winutils/ScreenLockListenerWin.cpp)
find_package(QREncode REQUIRED)
target_include_directories(vaultwerk_ui PRIVATE ${QRENCODE_INCLUDE_DIR})
target_link_libraries(vaultwerk_ui PUBLIC keepassxc_core Qt6::Widgets PRIVATE Qt6::Network ${QRENCODE_LIBRARY} Wtsapi32 User32 Crypt32 Dwmapi)
option(VAULTWERK_ENABLE_PROTECTED_CLIPBOARD "Protected clipboard Copy action (history/sync exclusion still needs a release check on Windows)" ON)
if(VAULTWERK_ENABLE_PROTECTED_CLIPBOARD)
    target_compile_definitions(vaultwerk_ui PRIVATE VAULTWERK_ENABLE_PROTECTED_CLIPBOARD)
endif()

qt_add_executable(vaultwerk WIN32 main.cpp vaultwerk.rc)
target_compile_features(vaultwerk PRIVATE cxx_std_20)
target_link_libraries(vaultwerk PRIVATE vaultwerk_ui)
qt_add_resources(vaultwerk_ui "vaultwerk_theme" PREFIX "/vaultwerk" FILES vaultwerk-light.qss vaultwerk-dark.qss vaultwerk.qss vaultwerk-logo.png)
