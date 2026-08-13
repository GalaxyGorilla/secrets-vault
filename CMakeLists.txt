cmake_minimum_required(VERSION 3.20)
project(secrets-vault VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ---------------------------------------------------------------------------
# Dependencies (provided by Conan via CMakeDeps generator)
# ---------------------------------------------------------------------------
find_package(libsodium REQUIRED)
find_package(libgcrypt REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(cJSON REQUIRED)
find_package(Argtable3 REQUIRED)
find_package(glib REQUIRED)

# ---------------------------------------------------------------------------
# Main executable
# ---------------------------------------------------------------------------
set(VAULT_SOURCES
    src/main.c
    src/cli.c
    src/crypto.c
    src/storage.c
    src/config.c
    src/utils.c
    src/sync.c
)

add_executable(${PROJECT_NAME} ${VAULT_SOURCES})

target_include_directories(${PROJECT_NAME}
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(${PROJECT_NAME}
    PRIVATE
        libsodium::libsodium
        libgcrypt::libgcrypt
        SQLite::SQLite3
        cjson::cjson
        argtable3::argtable3
        glib::glib
)

target_compile_definitions(${PROJECT_NAME} PRIVATE
    VAULT_VERSION="${PROJECT_VERSION}"
)

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
enable_testing()

add_executable(test_crypto tests/test_crypto.c src/crypto.c src/utils.c)
target_include_directories(test_crypto PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_crypto PRIVATE libsodium::libsodium libgcrypt::libgcrypt glib::glib)
target_compile_definitions(test_crypto PRIVATE VAULT_VERSION="${PROJECT_VERSION}")

add_executable(test_storage tests/test_storage.c src/storage.c src/utils.c)
target_include_directories(test_storage PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_storage PRIVATE SQLite::SQLite3 glib::glib)

add_test(NAME test_crypto COMMAND test_crypto)
add_test(NAME test_storage COMMAND test_storage)

# ---------------------------------------------------------------------------
# Install rules (creates a clean tree for syft to scan)
# ---------------------------------------------------------------------------
include(GNUInstallDirs)

install(TARGETS ${PROJECT_NAME}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(FILES include/vault.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(FILES conanfile.py
    DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/secrets-vault
)
