cmake_minimum_required(VERSION 3.16)
project(ProjectVaultChecks LANGUAGES CXX)

enable_testing()
add_executable(
    test-project-vault-access
    TestAccessController.cpp
    ../../src/projectvault/AccessController.cpp
)
target_include_directories(test-project-vault-access PRIVATE ../../src/projectvault)
set_target_properties(test-project-vault-access PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED YES)
add_test(NAME project-vault-access COMMAND test-project-vault-access)
