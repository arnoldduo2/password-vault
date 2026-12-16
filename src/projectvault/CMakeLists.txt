# SPDX-License-Identifier: GPL-3.0-only

add_library(vaultwerk_ui STATIC
    AccessController.cpp
    Authenticator.cpp
    BackupService.cpp
    CatalogStore.cpp
    CloudBackup.cpp
    CloudBackupTransfer.cpp
    DeviceProtection.cpp
    PayloadStore.cpp
    ProjectVaultWidget.cpp
    ProtectedClipboard.cpp
    ../gui/osutils/ScreenLockListener.cpp
    ../gui/osutils/ScreenLockListenerPrivate.cpp
    ../gui/osutils/winutils/ScreenLockListenerWin.cpp)
target_link_libraries(vaultwerk_ui PUBLIC keepassxc_core Qt6::Widgets PRIVATE Qt6::Network Wtsapi32 User32 Crypt32 Dwmapi)
option(VAULTWERK_ENABLE_PROTECTED_CLIPBOARD "Enable after verifying clipboard history and sync on Windows" OFF)
if(VAULTWERK_ENABLE_PROTECTED_CLIPBOARD)
    target_compile_definitions(vaultwerk_ui PRIVATE VAULTWERK_ENABLE_PROTECTED_CLIPBOARD)
endif()

qt_add_executable(vaultwerk WIN32 main.cpp)
target_compile_features(vaultwerk PRIVATE cxx_std_20)
target_link_libraries(vaultwerk PRIVATE vaultwerk_ui)
qt_add_resources(vaultwerk_ui "vaultwerk_theme" PREFIX "/vaultwerk" FILES vaultwerk-light.qss vaultwerk-dark.qss vaultwerk.qss)
