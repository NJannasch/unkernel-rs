plugins {
    id("com.android.library")
}

android {
    namespace = "dev.unkernel.uniffi"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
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
    // JNA runtime required by UniFFI Kotlin bindings on Android
    api("net.java.dev.jna:jna:5.17.0@aar")
    // Required by UniFFI's generated @RequiresApi(Build.VERSION_CODES.O) cleaner
    implementation("androidx.annotation:annotation:1.8.1")
}
