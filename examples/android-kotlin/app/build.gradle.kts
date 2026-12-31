plugins {
    id("com.android.application")
}

android {
    namespace = "dev.unkernel.pocket"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.unkernel.pocket"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = "0.17.2"
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}

dependencies {
    implementation(project(":unkernel-uniffi"))
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
}
