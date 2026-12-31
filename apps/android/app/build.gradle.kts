plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val nativeLibs = rootProject.file("../../out/android/jniLibs")

android {
    namespace = "com.meshtern.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.meshtern.android"
        minSdk = 26
        targetSdk = 35
        versionCode = 15
        versionName = "0.1.1-beta.3"
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64").filter {
                nativeLibs.resolve("$it/libmeshtern_android.so").isFile
            }
        }
    }

    val keystore = System.getenv("ANDROID_KEYSTORE_PATH")
    if (!keystore.isNullOrBlank()) {
        signingConfigs.create("release") {
            storeFile = file(keystore)
            storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
            keyAlias = System.getenv("ANDROID_KEY_ALIAS")
            keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
        }
    }
    buildTypes.getByName("release") {
        isMinifyEnabled = false
        signingConfig = signingConfigs.findByName("release")
    }

    buildFeatures { compose = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets["main"].jniLibs.srcDir(nativeLibs)
    sourceSets["main"].assets.srcDir(rootProject.file("../../out/android/assets"))
}

kotlin { compilerOptions.jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }

tasks.matching { it.name.startsWith("merge") && it.name.endsWith("JniLibFolders") }.configureEach {
    doFirst {
        check(nativeLibs.resolve("arm64-v8a/libmeshtern_android.so").isFile) {
            "Build the JNI library first with bash apps/android/scripts/build-jni.sh"
        }
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.05.01"))
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.0")
    implementation("com.caverock:androidsvg-aar:1.4")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20250107")
}
