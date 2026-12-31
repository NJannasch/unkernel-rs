pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "unkernel-pocket"
include(":app")
include(":unkernel-uniffi")
project(":unkernel-uniffi").projectDir = file("../../bindings/uniffi/android")
