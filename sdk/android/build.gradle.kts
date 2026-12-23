// TrajectDB Edge Android Library (AAR) Gradle Manifest (v1.13.2).
//
// Zero-dependency direct JNI packaging — no JNA or third-party runtime dependencies!
// Build native shared libraries into `src/main/jniLibs/<abi>/libtrajectdb.so` via:
//   ./scripts/build_edge_targets.sh android
// Supported Android NDK ABIs: arm64-v8a, x86_64, armeabi-v7a.

plugins {
    id("com.android.library") version "8.5.2"
    id("org.jetbrains.kotlin.android") version "2.0.21"
    id("maven-publish")
}

group = "ai.futureagi"
version = "1.13.2"

android {
    namespace = "ai.futureagi.trajectdb"
    compileSdk = 35

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64", "armeabi-v7a")
        }
    }

    sourceSets {
        getByName("main") {
            kotlin.srcDirs(".")
            jniLibs.srcDirs("src/main/jniLibs")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
            keepDebugSymbols += listOf("**/libtrajectdb.so")
        }
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

dependencies {
    // Zero external runtime dependencies: direct native JNI into libtrajectdb.so!
}

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                from(components["release"])
                groupId = "ai.futureagi"
                artifactId = "trajectdb-edge-android"
                version = project.version.toString()
            }
        }
    }
}
