#  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
#  Copyright (C) 2010 Felix Geyer <debfx@fobos.de>
#
#  This program is free software: you can redistribute it and/or modify
#  it under the terms of the GNU General Public License as published by
#  the Free Software Foundation, either version 2 or (at your option)
#  version 3 of the License.
#
#  This program is distributed in the hope that it will be useful,
#  but WITHOUT ANY WARRANTY; without even the implied warranty of
#  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#  GNU General Public License for more details.
#
#  You should have received a copy of the GNU General Public License
#  along with this program.  If not, see <http://www.gnu.org/licenses/>.

include_directories(
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_BINARY_DIR}
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_CURRENT_BINARY_DIR}/../src)

add_definitions(-DQT_TEST_LIB -DQT_NO_USE_NODISCARD_FILE_OPEN)

set(KEEPASSX_TEST_DATA_DIR ${CMAKE_CURRENT_SOURCE_DIR}/data)
configure_file(config-keepassx-tests.h.in ${CMAKE_CURRENT_BINARY_DIR}/config-keepassx-tests.h)

function(add_unit_test)
    cmake_parse_arguments(TEST "" "NAME" "SOURCES;LIBS;LAUNCHER" ${ARGN})
    add_executable(${TEST_NAME} ${TEST_SOURCES})
    target_link_libraries(${TEST_NAME} ${TEST_LIBS})
    add_test(NAME ${TEST_NAME} COMMAND ${TEST_LAUNCHER} ${TEST_NAME})
    set_tests_properties(${TEST_NAME} PROPERTIES ENVIRONMENT "LANG=en_US.UTF-8")
endfunction()

# Regression coverage for the Windows Arm64 windeployqt host-triplet resolution
# (see cmake/KPXCWindowsDeployQt.cmake). Pure CMake script tests, so they can run
# on any host platform, not just Windows.
add_test(NAME test_windows_deployqt_host_triplet_set
        COMMAND ${CMAKE_COMMAND} -DTEST_CASE=host-triplet-set
                -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/test_windows_deployqt_host_triplet.cmake")
add_test(NAME test_windows_deployqt_host_triplet_arm64
        COMMAND ${CMAKE_COMMAND} -DTEST_CASE=host-triplet-arm64
                -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/test_windows_deployqt_host_triplet.cmake")
add_test(NAME test_windows_deployqt_host_triplet_unset
        COMMAND ${CMAKE_COMMAND} -DTEST_CASE=host-triplet-unset
                -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/test_windows_deployqt_host_triplet.cmake")
set_tests_properties(test_windows_deployqt_host_triplet_unset PROPERTIES WILL_FAIL TRUE)

set(TEST_LIBRARIES keepassxc_gui Qt6::Test)

set(testsupport_SOURCES
        modeltest.cpp
        FailDevice.cpp
        mock/MockClock.cpp
        util/TemporaryFile.cpp)
add_library(testsupport STATIC ${testsupport_SOURCES})
target_link_libraries(testsupport Qt6::Core Qt6::Concurrent Qt6::Widgets Qt6::Test)

add_unit_test(NAME testgroup SOURCES TestGroup.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testkdbx2 SOURCES TestKdbx2.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testkdbx3 SOURCES TestKeePass2Format.cpp FailDevice.cpp mock/MockChallengeResponseKey.cpp TestKdbx3.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testkdbx4 SOURCES TestKeePass2Format.cpp FailDevice.cpp mock/MockChallengeResponseKey.cpp TestKdbx4.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testkeys SOURCES TestKeys.cpp mock/MockChallengeResponseKey.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testgroupmodel SOURCES TestGroupModel.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testentrymodel SOURCES TestEntryModel.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testcryptohash SOURCES TestCryptoHash.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testsymmetriccipher SOURCES TestSymmetricCipher.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testhashedblockstream SOURCES TestHashedBlockStream.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testhmacblockstream SOURCES TestHmacBlockStream.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testkeepass2randomstream SOURCES TestKeePass2RandomStream.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testmodified SOURCES TestModified.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testdeletedobjects SOURCES TestDeletedObjects.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testkeepass1reader SOURCES TestKeePass1Reader.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testimports SOURCES TestImports.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testautotype SOURCES TestAutoType.cpp
        LIBS testsupport ${TEST_LIBRARIES})
set_target_properties(testautotype PROPERTIES ENABLE_EXPORTS ON)

add_unit_test(NAME testentry SOURCES TestEntry.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testmerge SOURCES TestMerge.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testpasswordgenerator SOURCES TestPasswordGenerator.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testpasswordhealth SOURCES TestPasswordHealth.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testpassphrasegenerator SOURCES TestPassphraseGenerator.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testhibp SOURCES TestHibp.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testtotp SOURCES TestTotp.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testbase32 SOURCES TestBase32.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testcsvparser SOURCES TestCsvParser.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testrandomgenerator SOURCES TestRandomGenerator.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testentrysearcher SOURCES TestEntrySearcher.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testcsvexporter SOURCES TestCsvExporter.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testykchallengeresponsekey SOURCES TestYkChallengeResponseKey.cpp
        LIBS ${TEST_LIBRARIES})

add_unit_test(NAME testsharing SOURCES TestSharing.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testdatabase SOURCES TestDatabase.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testtools SOURCES TestTools.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testconfig SOURCES TestConfig.cpp
        LIBS testsupport ${TEST_LIBRARIES})

add_unit_test(NAME testcli SOURCES TestCli.cpp
        LIBS testsupport cli ${ZXCVBN_LIBRARIES} ${TEST_LIBRARIES})
target_compile_definitions(testcli PRIVATE KEEPASSX_CLI_PATH="$<TARGET_FILE:keepassxc-cli>")

if(KPXC_FEATURE_SSHAGENT)
    add_unit_test(NAME testopensshkey SOURCES TestOpenSSHKey.cpp
            LIBS sshagent testsupport ${TEST_LIBRARIES})
    if(NOT WIN32)
        add_unit_test(NAME testsshagent SOURCES TestSSHAgent.cpp
                LIBS sshagent testsupport ${TEST_LIBRARIES})
    endif()
endif()

if(KPXC_FEATURE_FDOSECRETS)
    add_unit_test(NAME testfdosecrets SOURCES TestFdoSecrets.cpp
        LIBS testsupport fdosecrets ${TEST_LIBRARIES})
endif()

if(KPXC_FEATURE_BROWSER)
    add_unit_test(NAME testbrowser SOURCES TestBrowser.cpp
        LIBS browser ${TEST_LIBRARIES})

    add_unit_test(NAME testpasskeys SOURCES TestPasskeys.cpp
        LIBS browser ${TEST_LIBRARIES})
endif()

if(KPXC_FEATURE_NETWORK OR KPXC_FEATURE_BROWSER)
    add_unit_test(NAME testurltools SOURCES TestUrlTools.cpp LIBS ${TEST_LIBRARIES})
endif()

if(KPXC_FEATURE_NETWORK)
    add_unit_test(NAME testupdatecheck SOURCES TestUpdateCheck.cpp
        LIBS ${TEST_LIBRARIES})

    add_unit_test(NAME testicondownloader SOURCES TestIconDownloader.cpp 
        LIBS ${TEST_LIBRARIES})
endif()

if(WITH_GUI_TESTS)
    add_subdirectory(gui)
endif()

add_unit_test(NAME testprojectvaultpayload
        SOURCES projectvault/TestPayloadStore.cpp ../src/projectvault/PayloadStore.cpp
        LIBS keepassxc_core Qt6::Test)

add_unit_test(NAME testprojectvaultcatalog
        SOURCES projectvault/TestCatalogStore.cpp ../src/projectvault/Authenticator.cpp ../src/projectvault/BackupService.cpp
                ../src/projectvault/BrowserAccess.cpp
                ../src/projectvault/CatalogStore.cpp ../src/projectvault/ItemTypes.cpp ../src/projectvault/Navigation.cpp
                ../src/projectvault/PayloadStore.cpp
        LIBS keepassxc_core Crypt32)

add_unit_test(NAME testprojectvaultimport
        SOURCES projectvault/TestImport.cpp ../src/projectvault/CatalogStore.cpp ../src/projectvault/ImportParsers.cpp
                ../src/projectvault/ImportService.cpp ../src/projectvault/ItemTypes.cpp ../src/projectvault/PayloadStore.cpp
                ../src/projectvault/PaymentData.cpp
        LIBS keepassxc_core Crypt32)

add_unit_test(NAME testprojectvaulthello
        SOURCES projectvault/TestHelloProtection.cpp ../src/projectvault/BackupService.cpp
                ../src/projectvault/CatalogStore.cpp ../src/projectvault/HelloProtection.cpp
                ../src/projectvault/ImportParsers.cpp ../src/projectvault/ImportService.cpp
                ../src/projectvault/ItemTypes.cpp ../src/projectvault/PayloadStore.cpp
                ../src/projectvault/PaymentData.cpp ../src/projectvault/SignInPolicy.cpp
        LIBS keepassxc_core Crypt32)

add_unit_test(NAME testprojectvaultnavigation
        SOURCES projectvault/TestNavigation.cpp ../src/projectvault/ItemTypes.cpp ../src/projectvault/Navigation.cpp
        LIBS Qt6::Core)
target_include_directories(testprojectvaultnavigation PRIVATE ../src)

add_unit_test(NAME testprojectvaultitemtypes
        SOURCES projectvault/TestItemTypes.cpp ../src/projectvault/ItemTypes.cpp
        LIBS Qt6::Core)
target_include_directories(testprojectvaultitemtypes PRIVATE ../src)

add_unit_test(NAME testprojectvaultpayment
        SOURCES projectvault/TestPaymentData.cpp ../src/projectvault/ItemTypes.cpp ../src/projectvault/PaymentData.cpp
        LIBS Qt6::Core)
target_include_directories(testprojectvaultpayment PRIVATE ../src)

add_unit_test(NAME testprojectvaultaudit
        SOURCES projectvault/TestAuditEngine.cpp ../src/projectvault/AuditEngine.cpp ../src/projectvault/ItemTypes.cpp
        LIBS Qt6::Core)
target_include_directories(testprojectvaultaudit PRIVATE ../src)

add_unit_test(NAME testprojectvaultenvline
        SOURCES projectvault/TestEnvLine.cpp ../src/projectvault/EnvLine.cpp ../src/projectvault/ItemTypes.cpp
        LIBS Qt6::Core)
target_include_directories(testprojectvaultenvline PRIVATE ../src)

add_unit_test(NAME testprojectvaultaccess
        SOURCES projectvault/TestAccessController.cpp ../src/projectvault/AccessController.cpp
        LIBS Qt6::Core)
target_include_directories(testprojectvaultaccess PRIVATE ../src/projectvault)

add_unit_test(NAME testprojectvaultsitematch
        SOURCES projectvault/TestSiteMatch.cpp ../src/projectvault/SiteMatch.cpp
        LIBS Qt6::Core Qt6::Network Qt6::Test)
target_include_directories(testprojectvaultsitematch PRIVATE ../src)

add_unit_test(NAME testprojectvaultpaymentcompany
        SOURCES projectvault/TestPaymentCompany.cpp ../src/projectvault/PaymentCompany.cpp
                ../src/projectvault/SiteMatch.cpp
        LIBS Qt6::Core Qt6::Network Qt6::Test)
target_include_directories(testprojectvaultpaymentcompany PRIVATE ../src)

if(WIN32)
    add_unit_test(NAME testprojectvaultcatalogui
            SOURCES projectvault/TestCatalogWindow.cpp ../src/projectvault/UpdateSigning.cpp
            LIBS vaultwerk_ui Qt6::Network Qt6::Test)
    set_property(TEST testprojectvaultcatalogui APPEND PROPERTY ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
    add_unit_test(NAME testprojectvaultpaymentui
            SOURCES projectvault/TestPaymentWindow.cpp
            LIBS vaultwerk_ui)
    set_property(TEST testprojectvaultpaymentui APPEND PROPERTY ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
    add_unit_test(NAME testprojectvaultclipboard
            SOURCES projectvault/TestProtectedClipboard.cpp ../src/projectvault/ProtectedClipboard.cpp
            LIBS Qt6::Core User32)
    set_tests_properties(testprojectvaultclipboard PROPERTIES SKIP_RETURN_CODE 77)
    add_unit_test(NAME testprojectvaultsession
            SOURCES projectvault/TestVaultSession.cpp
            LIBS vaultwerk_ui Qt6::Test)
    add_unit_test(NAME testprojectvaultbroker
            SOURCES projectvault/TestBrowserBroker.cpp
            LIBS vaultwerk_ui Qt6::Network Qt6::Test)
    set_property(TEST testprojectvaultbroker APPEND PROPERTY ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
    add_unit_test(NAME testprojectvaultupdate
            SOURCES projectvault/TestUpdate.cpp ../src/projectvault/UpdateSigning.cpp
            LIBS vaultwerk_ui Qt6::Test)
    add_executable(testprojectvaultcloud projectvault/TestCloudBackup.cpp)
    target_link_libraries(testprojectvaultcloud PRIVATE vaultwerk_ui Qt6::Network)
    add_unit_test(NAME testprojectvaultcloudtransfer
            SOURCES projectvault/TestCloudBackupTransfer.cpp ../src/projectvault/CloudBackupTransfer.cpp
            LIBS Qt6::Core)
    add_unit_test(NAME testprojectvaultbridge
            SOURCES projectvault/TestBridge.cpp ../src/projectvault/BridgeProtocol.cpp
                    ../src/projectvault/BridgeServer.cpp ../src/projectvault/BrowserRegistration.cpp
            LIBS Qt6::Core Qt6::Network Qt6::Test Advapi32)
    target_include_directories(testprojectvaultbridge PRIVATE ../src)
    target_compile_definitions(testprojectvaultbridge PRIVATE VAULTWERK_BRIDGE="$<TARGET_FILE:vaultwerk-bridge>"
            VAULTWERK_EXTENSION="${CMAKE_SOURCE_DIR}/extension")
    add_dependencies(testprojectvaultbridge vaultwerk-bridge)
    # Both write and remove the same browser connection file in Qt's test folder, so they can't run at the same time.
    set_tests_properties(testprojectvaultcatalogui testprojectvaultbridge PROPERTIES RESOURCE_LOCK browser_registration)
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        set(vaultwerk_gateway_test "${CMAKE_CURRENT_SOURCE_DIR}/projectvault/test_mystorage_gateway.py")
        add_test(NAME testprojectvaultgateway COMMAND "${Python3_EXECUTABLE}" -I "${vaultwerk_gateway_test}")
        find_program(VAULTWERK_TEST_OPENSSL NAMES openssl HINTS "$ENV{ProgramFiles}/Git/usr/bin")
        if(VAULTWERK_TEST_OPENSSL)
            add_test(NAME testprojectvaultcloud
                    COMMAND "${Python3_EXECUTABLE}" -I "${vaultwerk_gateway_test}"
                            --native $<TARGET_FILE:testprojectvaultcloud> "${VAULTWERK_TEST_OPENSSL}")
        endif()
    endif()
endif()
