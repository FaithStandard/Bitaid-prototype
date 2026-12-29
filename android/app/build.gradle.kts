plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.bitaid.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.bitaid.app"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.4.0-signet"

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    // Every debug build has the same signature, so a new test build installs over the last one and keeps
    // its data. The key is in this public repository: anyone can sign with it, so it proves nothing about
    // who made an app. TEST CHAINS ONLY. A release must have its own key, kept outside the repository;
    // the release type below has none on purpose, so it cannot be installed as it is.
    signingConfigs {
        getByName("debug") {
            storeFile = file("test-only.keystore")
            storePassword = "bitaid-test"
            keyAlias = "bitaid-test"
            keyPassword = "bitaid-test"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation(platform("androidx.compose:compose-bom:2024.10.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.9.3")
    // Biometric prompt for fingerprint panic trigger (hardware-backed, zero cloud)
    implementation("androidx.biometric:biometric:1.1.0")
    // Offline QR scanner for pairing app_light.txt (Apache-2.0, zero Google Play Services)
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    // Offline OpenStreetMap vector renderer (Mapsforge, LGPL-3.0; pure JVM, zero native .so bloat)
    implementation("org.mapsforge:mapsforge-core:0.23.0")
    implementation("org.mapsforge:mapsforge-map:0.23.0")
    implementation("org.mapsforge:mapsforge-map-reader:0.23.0")
    implementation("org.mapsforge:mapsforge-map-android:0.23.0")
    implementation("org.mapsforge:mapsforge-themes:0.23.0")
    // Google Tink (Apache-2.0): hardware-backed Android Keystore master key + AES256-GCM AEAD
    implementation("com.google.crypto.tink:tink-android:1.15.0")
    // CameraX + LifecycleService for local dual-camera emergency recording
    val cameraxVersion = "1.4.0"
    implementation("androidx.camera:camera-core:$cameraxVersion")
    implementation("androidx.camera:camera-camera2:$cameraxVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraxVersion")
    implementation("androidx.camera:camera-video:$cameraxVersion")
    implementation("androidx.lifecycle:lifecycle-service:2.8.7")
}
