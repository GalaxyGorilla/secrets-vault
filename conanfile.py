from conan import ConanFile
from conan.tools.cmake import CMake, cmake_layout


class SecretsVaultRecipe(ConanFile):
    name = "secrets-vault"
    version = "0.1.0"
    license = "MIT"
    author = "SBOM Demo Team"
    url = "https://example.com/secrets-vault"
    description = "Offline CLI-based secrets vault for SBOM demonstration"
    topics = ("secrets", "vault", "security", "sbom", "demo")
    settings = "os", "compiler", "build_type", "arch"
    generators = "CMakeDeps", "CMakeToolchain"

    def requirements(self):
        self.requires("libsodium/1.0.20")
        self.requires("libgcrypt/1.10.3")
        self.requires("sqlite3/3.43.2")
        self.requires("cjson/1.7.18")
        self.requires("argtable3/3.2.2")
        self.requires("glib/2.78.3")

    def layout(self):
        cmake_layout(self)

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()

    def package(self):
        cmake = CMake(self)
        cmake.install()
