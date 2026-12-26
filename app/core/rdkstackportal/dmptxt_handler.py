from dataclasses import dataclass, field
from collections import defaultdict
from typing import Dict, List, Optional, Set,Any
import os
import re
import fnmatch

import logging
logger = logging.getLogger(__name__)

# Crash-indicator functions that identify the thread which triggered the crash.
# Matched exactly or as a case-insensitive substring for decorated/mangled names.
CRASH_SIGNAL_FUNCTIONS: frozenset = frozenset({
    # Signal delivery
    "abort", "__GI_abort", "raise", "__GI_raise", "gsignal",
    "tgkill", "kill", "tkill",
    "__pthread_kill", "__pthread_kill_implementation",
    # Heap corruption / libc fatal handlers
    "malloc_printerr", "__libc_message", "__GI___libc_message",
    # Stack / assertion / exception
    "__stack_chk_fail", "__GI___stack_chk_fail",
    "__assert_fail", "__GI___assert_fail", "__assert_perror_fail",
    "__cxa_throw", "__cxa_terminate_handler", "__cxa_call_terminate",
    # C++ terminate
    "std::terminate", "std::__terminate", "_ZSt9terminatev",
    # Generic crash/signal handlers (common in RDK components)
    "signal_handler", "crash_handler", "fault_handler",
    "CrashHandler", "SignalHandler",
})

# Substrings checked (case-insensitive) when the exact function name is not in
# CRASH_SIGNAL_FUNCTIONS, to catch mangled / decorated / prefixed variants.
CRASH_SIGNAL_SUBSTRINGS: tuple = (
    "abort", "raise", "malloc_printerr",
    "__stack_chk_fail", "__assert_fail",
    "__cxa_throw", "terminate", "__pthread_kill",
)


SIGNATURE_DEPTH = 12
# how many frames to scan for semantic classification (e.g. allocator, wait, network)
SEMANTIC_FRAME_LIMIT = 25 

SEMANTIC_PATTERNS = {
    "allocator": [
        "malloc_printerr",
        "malloc_consolidate",
        "free",
        "unlink_chunk",
        "_int_free",
        "libc_free",
        "jemalloc",
        "tcmalloc",
        "new",
        "delete",
        "double_free",
        "corrupt",
    ],

    "wait": [
        "pthread_cond_wait",
        "pthread_cond_timedwait",
        "futex",
        "lll_lock_wait",
        "mutex_lock",
        "waitstate",
        "sleep",
    ],

    "io_wait": [
        "poll",
        "select",
        "epoll_wait",
        "kevent",
    ],

    "sync_framework": [
        "event::lock",
        "criticalsection::lock",
        "conditionvariable::wait",
        "lock(unsigned int)",
        "unlock",
        "mutex",
        "signal",
        "semaphore",
    ],

    "network": [
        "socket",
        "socketport",
        "recv",
        "send",
        "grpc",
        "curl",
        "http",
        "ssl",
        "tcp",
        "udp",
        "connection",
        "remoteconnectionmap",
        "websocket",
    ],

    "rpc_framework": [
        "rpc",
        "communicator",
        "job::invoke",
        "ipcchannel",
        "proxytype",
        "remoteconnectionmap",
    ],

    "media": [
        "gst",
        "gstreamer",
        "audio",
        "video",
        "ffmpeg",
        "alsa",
        "pulse",
        "decoder",
    ],

    "rendering": [
        "egl",
        "libgl.so",
        "opengl",
        "gles",
        "vulkan",
        "gpu",
        "drm",
        "weston",
        "compositor",
    ],

    "crash": [
        "abort",
        "assert",
        "segfault",
        "sigabrt",
        "sigsegv",
        "terminate",
        "raise",
        "fault_handler",
        "signal_handler",
        "crash_handler",
    ],

    "destructor": [
        "_fini",
        "__cxa_finalize",
        "destructor",
        "shutdown",
        "destroy",
        "cleanup",
        "finalize",
        "dispose",
        "teardown",
        "deinit",
        "uninit",
    ],

    "filesystem": [
        "fsync",
        "fdatasync",
        "pread",
        "pwrite",
        "fread",
        "fwrite",
        "lseek",
        "fstat",
    ],

    "lifecycle": [
        "open",
        "close",
        "closed",
        "create",
        "destroy",
        "initialize",
        "init",
        "deinitialize",
        "deinit",
        "activate",
        "deactivate",
        "register",
        "unregister",
        "acquire",
        "release",
        "instantiate",
    ],

    "framework": [
        "workerpool",
        "threadpool",
        "waitstate",
        "minion",
        "executor",
        "pluginhost",
        "service",
        "controller",
    ],

    "systemmodule": [
        "libc.so",
        "libpthread",
        "ld-linux",
        "glibc",
    ],
}



CATEGORY_WEIGHTS = {
    "allocator": 100,
    "crash": 80,
    "destructor": 50,
    "lifecycle": 35,
    "rpc_framework": 30,
    "framework": 20,
    "sync_framework": 20,
    "media": 20,
    "network": 15,
    "rendering": 10,
    "filesystem": 5,
    "systemmodule": 0,
    "wait": -30,
    "io_wait": -40,
}


NOISE_TOP_FRAMES = {
    "pthread_cond_wait",
    "futex",
    "futex_abstimed_wait_common",
    "futex_abstimed_wait",
    "sem_wait",
    "sem_timedwait",
    "poll",
    "select",
    "epoll_wait",
    "g_main_loop_run",
    "libc_do_syscall",
    "syscall",
    "start_thread",
    "clone",
    "libc_start_call_main",
    "libc_start_main_impl",
}


LOW_LEVEL_MODULES = {
    "c++",
    "libglib*",
    "libusb*",
    "gcc-runtime*",
    "libc*",
    "hdmicec*",
    "librtCoreExt*",
    "librdkperf*",
    "libRCEC*",
    "libRCECOSHal*",
    "libdbus*",
    "libIARMBus*",
    "libsystemd*",
    "libusb*",
    "libstdc*",
    "libgobject*",
    "libgrpc_unsecure*",
    "libgsthttpsrc*",
    #arm7arch specific low-level modules
    "lib32-glib*",
    "glib*",
    "gstreamer*",
    "WPEWebKit*",
}

LIFECYCLE_INVERSES = {
    "open": {"close", "closed", "shutdown", "disconnect", "release"},
    "close": {"open", "connect", "register", "acquire"},
    "closed": {"open", "connect", "register", "acquire"},
    "register": {"unregister", "remove", "close", "closed"},
    "unregister": {"register", "open", "create"},
    "create": {"destroy", "release", "close"},
    "destroy": {"create", "open", "init", "initialize"},
    "initialize": {"deinitialize", "shutdown", "release"},
    "init": {"deinit", "destroy", "shutdown", "release"},
    "activate": {"deactivate", "shutdown", "stop"},
    "deactivate": {"activate", "start", "initialize"},
    "acquire": {"release", "close", "destroy"},
    "release": {"acquire", "open", "create"},
    "lock": {"unlock"},
    "unlock": {"lock"},
    "start": {"stop", "shutdown"},
    "stop": {"start", "resume"},
}

SYNC_HINTS = {
    "lock", "unlock", "criticalsection", "mutex", "cond", "wait",
    "futex", "event", "signal", "semaphore"
}

FLOW_HINTS = {
    "threadpool", "workerpool", "executor", "minion",
    "rpc", "communicator", "instantiate", "activate",
    "service", "pluginhost", "socketport", "resourcemonitor"
}


GENERIC_WAIT_METHODS = {
    "clone",
    "start_thread",
    "libc_do_syscall",
    "futex_abstimed_wait_common",
    "pthread_cond_wait",
    "pthread_cond_timedwait",
    "epoll_wait",
    "poll",
}

RDK_COMPONENT_REPO_NAME = {
    "aamp": [
        "libaamp*",
        "libaampjsbindings*",
        "libabr*",
        "libbaseconversion*",
        "libgstaamp*",
        "libgstsubtecbin*",
        "libgstsubtecmp4transform*",
        "libgstsubtecsink*",
        "libgstvipertransform*",
        "libmetrics*",
        "libplayerfbinterface*",
        "libplayergstinterface*",
        "libplayerjsonobject*",
        "libplayerlogmanager*",
        "libsubtec*",
        "libsubtec_connector*",
    ],
    "airplay-daemon": [
        "libADK.Television.OpenSSL*",
        "libAirPlay*",
        "libAirPlayDaemon*",
        "libAirPlaySupport*",
        "libAppleAssetsUpdater*",
        "libAudioConverter*",
        "libAudioStream*",
        "libCoreUtils*",
        "libScreenStream*",
        "libWPEFrameworkHomeKitTV*",
    ],
    "airplay-libwebsockets": [
        "libairplaywebsockets*",
        "libwebsockets*",
        "libwebsockets-evlib_uv*",
    ],
    "app-gateway-cpc": [
        "libWPEFrameworkBadger*",
        "libWPEFrameworkFbAdvertising*",
        "libWPEFrameworkFbAsLinchPin*",
        "libWPEFrameworkFbDiscovery*",
        "libWPEFrameworkFbEntos*",
        "libWPEFrameworkFbMetrics*",
        "libWPEFrameworkFbPrivacy*",
        "libWPEFrameworkLaunchDelegate*",
        "libWPEFrameworkOttServices*",
        "libWPEFrameworkOttServicesImplementation*",
        "libWPEFrameworkXvpClient*",
    ],
    "asappsserviced-debug": [
        "libgstasplayer*",
        "libqwayland-sky-rdk*",
        "libskyq-input*",
        "libwayland_skyq_client*",
        "libwesteros_plugin_sky_apps*",
        "libwesteros_plugin_sky_dummy*",
        "libwesteros_plugin_sky_input*",
        "libwesteros_plugin_sky_inputfd*",
        "libwesteros_plugin_sky_player*",
        "libwesteros_plugin_sky_shell*",
        "libwesteros_plugin_sky_subtitles*",
        "libwesteros_render_skyplayer*",
        "libwesteros_render_skywrapper*",
        "libwl-simple-shell*",
    ],
    "assecurityagent": [
        "libassecurityagent*",
    ],
    "audiocapturemgr": [
        "libaudiocapturemgr*",
    ],
    "bluetooth-core": [
        "libbtrCore*",
        "libbtrCoreIfce*",
    ],
    "bluetooth-mgr": [
        "libBTMgr*",
        "libbtrMgrAudioCapture*",
        "libbtrMgrColumbo*",
        "libbtrMgrLeOnboarding*",
        "libbtrMgrPersistInterface*",
        "libbtrMgrStreamIn*",
        "libbtrMgrStreamOut*",
        "libbtrMgrSysDiag*",
    ],
    "bluez5": [
        "libbluetooth*",
    ],
    "browserlauncher": [
        "libAAMPExtension*",
        "libBadgerExtension*",
        "libHbbtvViewExtension*",
        "libOrbExtension*",
        "libSkyLogExtension*",
        "libSkyWebKitBackend*",
        "libWpeQueryExtension*",
    ],
    "cimplog": [
        "libcimplog*",
    ],
    "civetweb-lite": [
        "libcivetweb_lite*",
    ],
    "cjwt": [
        "libcjwt*",
    ],
    "commonutilities": [
        "libdwnlutil*",
        "libfwutils*",
        "libparsejson*",
        "libuploadutil*",
    ],
    "ctrlm-main": [
        "libctrlm-fta*",
    ],
    "dcmd": [
        "libuploadstblogs*",
    ],
    "devicesettings": [
        "libds*",
        "libds-cli*",
        "libdshalcli*",
        "libdshalsrv*",
    ],
    "dial": [
        "libnfCallbacks*",
    ],
    "dobby": [
        "libAppServicesRdkPlugin*",
        "libDeviceMapperPlugin*",
        "libEthanLogPlugin*",
        "libGpuPlugin*",
        "libHttpProxyPlugin*",
        "libIonMemoryPlugin*",
        "libIpcPlugin*",
        "libLocalTimePlugin*",
        "libLoggingPlugin*",
        "libMinidumpPlugin*",
        "libMulticastSocketsPlugin*",
        "libNetworkingPlugin*",
        "libOOMCrashPlugin*",
        "libOpenCDMPlugin*",
        "libPerfettoPlugin*",
        "libRtSchedulingPlugin*",
        "libStoragePlugin*",
        "libethanlog*",
        "libocispec*",
    ],
    "dobby-thunderplugin": [
        "libThunderPlugin*",
    ],
    "dtm-analytics": [
        "libDtmAnalytics*",
        "libMockDtmAnalytics*",
    ],
    "dvbsubdecoder": [
        "libdvbsubdecoder*",
    ],
    "entservices-account": [
        "libWPEFrameworkAccount*",
        "libWPEFrameworkAccountImplementation*",
    ],
    "entservices-apis": [
        "libWPEFrameworkDefinitions*",
        "libWPEFrameworkMarshalling*",
        # lib32 - arm7arch specific low-level modules
        "lib32-entservices-apis",
        # arm8arch specific low-level modules
        "libentservices-apis*",
    ],
    "entservices-appgateway": [
        "libWPEFrameworkAppGateway*",
        "libWPEFrameworkAppGatewayCommon*",
        "libWPEFrameworkAppNotifications*",
    ],
    "entservices-avinput": [
        "libWPEFrameworkAVInput*",
        "libWPEFrameworkAVInputImplementation*",
    ],
    "entservices-avoutput": [
        "libWPEFrameworkAVOutput*",
    ],
    "entservices-backupmanager": [
        "libWPEFrameworkBackupManager*",
        "libWPEFrameworkBackupManagerImplementation*",
    ],
    "entservices-cloudstore": [
        "libWPEFrameworkCloudStore*",
        "libWPEFrameworkCloudStoreImplementation*",
    ],
    "entservices-connectivity": [
        "libWPEFrameworkBluetooth*",
    ],
    "entservices-cpc-apis": [
        "libWPEFrameworkCpc_Definitions*",
        "libWPEFrameworkCpc_Marshalling*",
    ],
    "entservices-cryptography": [
        "libWPEFrameworkCryptographyExtAccess*",
    ],
    "entservices-devicediagnostics": [
        "libWPEFrameworkDeviceDiagnostics*",
        "libWPEFrameworkDeviceDiagnosticsImplementation*",
    ],
    "entservices-deviceinfo": [
        "libWPEFrameworkDeviceInfo*",
        "libWPEFrameworkDeviceInfoImplementation*",
    ],
    "entservices-displayinfo": [
        "libWPEFrameworkDisplayInfo*",
    ],
    "entservices-displaysettings": [
        "libWPEFrameworkDisplaySettings*",
    ],
    "entservices-firmwaredownload": [
        "libWPEFrameworkFirmwareDownload*",
        "libWPEFrameworkFirmwareDownloadImplementation*",
    ],
    "entservices-firmwareupdate": [
        "libWPEFrameworkFirmwareUpdate*",
        "libWPEFrameworkFirmwareUpdateImplementation*",
    ],
    "entservices-framerate": [
        "libWPEFrameworkFrameRate*",
        "libWPEFrameworkFrameRateImplementation*",
    ],
    "entservices-frontpanel": [
        "libWPEFrameworkFrontPanel*",
        "libWPEFrameworkFrontPanelImplementation*",
    ],
    "entservices-hdcpprofile": [
        "libWPEFrameworkHdcpProfile*",
        "libWPEFrameworkHdcpProfileImplementation*",
    ],
    "entservices-hdmicecsink": [
        "libWPEFrameworkHdmiCecSink*",
        "libWPEFrameworkHdmiCecSinkImplementation*",
    ],
    "entservices-hdmicecsource": [
        "libWPEFrameworkHdmiCecSource*",
        "libWPEFrameworkHdmiCecSourceImplementation*",
    ],
    "entservices-infra": [
        "libWPEFrameworkAnalytics*",
        "libWPEFrameworkNativeJS*",
        "libWPEFrameworkResourceManager*",
        "libWPEFrameworkResourceManagerImplementation*",
    ],
    "entservices-ledcontrol": [
        "libWPEFrameworkLEDControl*",
        "libWPEFrameworkLEDControlImplementation*",
    ],
    "entservices-mediaanddrm": [
        "libWPEFrameworkSystemAudioPlayer*",
        "libWPEFrameworkTextToSpeech*",
    ],
    "entservices-messagecontrol": [
        "libWPEFrameworkMessageControl*",
    ],
    "entservices-migration": [
        "libWPEFrameworkMigration*",
        "libWPEFrameworkMigrationImplementation*",
    ],
    "entservices-miracast": [
        "libWPEFrameworkMiracastPlayer*",
        "libWPEFrameworkMiracastPlayerImplementation*",
        "libWPEFrameworkMiracastService*",
        "libWPEFrameworkMiracastServiceImplementation*",
    ],
    "entservices-monitor": [
        "libWPEFrameworkMonitor*",
    ],
    "entservices-ocicontainer": [
        "libWPEFrameworkOCIContainer*",
    ],
    "entservices-opencdmi": [
        "libWPEFrameworkOCDM*",
        "libWPEFrameworkOCDMImpl*",
    ],
    "entservices-peripherals": [
        "libWPEFrameworkMotionDetection*",
        "libWPEFrameworkRemoteControl*",
        "libWPEFrameworkVoiceControl*",
    ],
    "entservices-persistentstore": [
        "libWPEFrameworkPersistentStore*",
        "libWPEFrameworkPersistentStoreImplementation*",
    ],
    "entservices-playerinfo": [
        "libWPEFrameworkPlayerInfo*",
    ],
    "entservices-powermanager": [
        "libWPEFrameworkPowerManager*",
        "libWPEFrameworkPowerManagerImplementation*",
    ],
    "entservices-rdkappmanagers": [
        "libWPEFrameworkAppManager*",
        "libWPEFrameworkAppManagerImplementation*",
        "libWPEFrameworkAppStorageManager*",
        "libWPEFrameworkAppStorageManagerImplementation*",
        "libWPEFrameworkDownloadManager*",
        "libWPEFrameworkDownloadManagerImplementation*",
        "libWPEFrameworkLifecycleManager*",
        "libWPEFrameworkPackageManagerRDKEMS*",
        "libWPEFrameworkPreinstallManager*",
        "libWPEFrameworkPreinstallManagerImplementation*",
        "libWPEFrameworkRDKWindowManager*",
        "libWPEFrameworkRDKWindowManagerImplementation*",
        "libWPEFrameworkRuntimeManager*",
        "libWPEFrameworkRuntimeManagerImplementation*",
        "libWPEFrameworkTelemetryMetrics*",
        "libWPEFrameworkTelemetryMetricsImplementation*",
    ],
    "entservices-runtime": [
        "libWPEFrameworkPerformanceMetrics*",
    ],
    "entservices-screencapture": [
        "libWPEFrameworkScreenCapture*",
        "libWPEFrameworkScreenCaptureImplementation*",
    ],
    "entservices-sharedstorage": [
        "libWPEFrameworkSharedStorage*",
        "libWPEFrameworkSharedStorageImplementation*",
    ],
    "entservices-softwareupdate": [
        "libWPEFrameworkMaintenanceManager*",
    ],
    "entservices-systemmode": [
        "libWPEFrameworkSystemMode*",
        "libWPEFrameworkSystemModeImplementation*",
    ],
    "entservices-systemservices": [
        "libWPEFrameworkSystemServices*",
    ],
    "entservices-telemetry": [
        "libWPEFrameworkTelemetry*",
        "libWPEFrameworkTelemetryImplementation*",
    ],
    "entservices-usbdevice": [
        "libWPEFrameworkUSBDevice*",
        "libWPEFrameworkUSBDeviceImplementation*",
    ],
    "entservices-usbmassstorage": [
        "libWPEFrameworkUSBMassStorage*",
        "libWPEFrameworkUSBMassStorageImplementation*",
    ],
    "entservices-userpreferences": [
        "libWPEFrameworkUserPreferences*",
    ],
    "entservices-usersettings": [
        "libWPEFrameworkUserSettings*",
        "libWPEFrameworkUserSettingsImplementation*",
    ],
    "entservices-warehouse": [
        "libWPEFrameworkWarehouse*",
        "libWPEFrameworkWarehouseImplementation*",
    ],
    "entservices-xcast": [
        "libWPEFrameworkGStreamerPlayer*",
        "libWPEFrameworkGStreamerPlayerImplementation*",
        "libWPEFrameworkXCast*",
        "libWPEFrameworkXCastImplementation*",
    ],
    "fdk-aac": [
        "libfdk-aac*",
    ],
    "firebolt-native-aamp-sdk": [
        "libFireboltAamp*",
    ],
    "firebolt-native-sdk": [
        "libFireboltSDK*",
    ],
    "firebolt-native-transport": [
        "libFireboltTransportAamp*",
    ],
    "fog": [
        "libipdvr*",
    ],
    "hdmicec": [
        "libRCEC*",
        "libRCECOSHal*",
    ],
    "iarmbus": [
        "libIARMBus*",
    ],
    "iarmmgrs": [
        "libiarmUtils*",
    ],
    "ipcontrol": [
        "libipcontrol*",
    ],
    "javascriptcore": [
        "libJavaScriptCore*",
    ],
    "libasservice": [
        "libasservice*",
    ],
    "libcertifier": [
        "libcertifier*",
    ],
    "libloader-app": [
        "libelf_loader_sandbox*",
        "libloader_app*",
    ],
    "libpackage": [
        "libPackage*",
    ],
    "libparodus": [
        "liblibparodus*",
    ],
    "libsyswrapper": [
        "libsecure_wrapper*",
    ],
    "libunpriv": [
        "libprivilege*",
    ],
    "libwpe": [
        "libwpe-1.0*",
    ],
    "mediarite-base": [
        "libBasicDvbStringPlugin*",
        "libFutarqueCore*",
        "libFutarqueHal*",
        "libHalKeysPlugin*",
        "libSafeSetenv*",
        "libWPEFrameworkMediaGuide*",
        "libWPEFrameworkMediaPlayer*",
        "libWPEFrameworkMediaServices*",
        "libWPEFrameworkMediaSettings*",
        "libWPEFrameworkMediaSystem*",
        "libWPEFrameworkMediaTuners*",
    ],
    "mediarite-mapi": [
        "libFutarqueBasic*",
        "libMapiRpc*",
    ],
    "motiondetector-hal-noop": [
        "libmd-hal*",
        "libmdhal*",
    ],
    "netflix-5.3.1": [
        "libJavaScriptCore*",
        "libnetflix*",
    ],
    "networkmanager-plugin": [
        "libWPEFrameworkNetwork*",
        "libWPEFrameworkNetworkManager*",
        "libWPEFrameworkNetworkManagerImpl*",
        "libWPEFrameworkNetworkManagerProxy*",
        "libWPEFrameworkWiFiManager*",
        # lib32 - arm7arch specific low-level modules
        "lib32-networkmanager-plugin*",
    ],
    "nfrtool": [
        "libnfrtoolCore*",
    ],
    "packagemanager": [
        "libWPEFrameworkPackageManager*",
    ],
    "qtbase": [
        "libQt5Concurrent*",
        "libQt5Core*",
        "libQt5DBus*",
        "libQt5Gui*",
        "libQt5Network*",
        "libQt5OpenGL*",
        "libQt5PrintSupport*",
        "libQt5Sql*",
        "libQt5Test*",
        "libQt5Widgets*",
        "libQt5Xml*",
        "libcomposeplatforminputcontextplugin*",
        "libibusplatforminputcontextplugin*",
        "libqconnmanbearer*",
        "libqevdevkeyboardplugin*",
        "libqevdevmouseplugin*",
        "libqevdevtabletplugin*",
        "libqevdevtouchplugin*",
        "libqgenericbearer*",
        "libqjpeg*",
        "libqlibinputplugin*",
        "libqminimal*",
        "libqnmbearer*",
        "libqoffscreen*",
        "libqtuiotouchplugin*",
        "libqvnc*",
        "libqxdgdesktopportal*",
    ],
    "qtdeclarative": [
        "libQt5Qml*",
        "libQt5QmlModels*",
        "libQt5QmlWorkerScript*",
        "libQt5Quick*",
        "libQt5QuickParticles*",
        "libQt5QuickShapes*",
        "libQt5QuickTest*",
        "libQt5QuickWidgets*",
        "liblabsanimationplugin*",
        "liblabsmodelsplugin*",
        "libmodelsplugin*",
        "libparticlesplugin*",
        "libqmldbg_debugger*",
        "libqmldbg_inspector*",
        "libqmldbg_local*",
        "libqmldbg_messages*",
        "libqmldbg_native*",
        "libqmldbg_nativedebugger*",
        "libqmldbg_preview*",
        "libqmldbg_profiler*",
        "libqmldbg_quickprofiler*",
        "libqmldbg_server*",
        "libqmldbg_tcp*",
        "libqmlfolderlistmodelplugin*",
        "libqmllocalstorageplugin*",
        "libqmlplugin*",
        "libqmlsettingsplugin*",
        "libqmlshapesplugin*",
        "libqmltestplugin*",
        "libqmlwavefrontmeshplugin*",
        "libqquicklayoutsplugin*",
        "libqtqmlstatemachine*",
        "libqtquick2plugin*",
        "libsharedimageplugin*",
        "libwindowplugin*",
        "libworkerscriptplugin*",
    ],
    "qtwayland": [
        "libQt5WaylandClient*",
        "libQt5WaylandCompositor*",
        "libbradient*",
        "libfullscreen-shell-v1*",
        "libivi-shell*",
        "libqt-plugin-wayland-egl*",
        "libqt-wayland-compositor-shm-emulation-server*",
        "libqt-wayland-compositor-wayland-egl*",
        "libqt-wayland-compositor-wayland-eglstream-controller*",
        "libqwayland-egl*",
        "libqwayland-generic*",
        "libqwaylandcompositorplugin*",
        "libqwaylandtexturesharing*",
        "libqwaylandtexturesharingextension*",
        "libshm-emulation-server*",
        "libwl-shell*",
        "libxdg-shell*",
        "libxdg-shell-v5*",
        "libxdg-shell-v6*",
    ],
    "qtwebsockets": [
        "libQt5WebSockets*",
        "libdeclarative_qmlwebsockets*",
    ],
    "ralf-utils": [
        "libralf*",
    ],
    "rbus": [
        "librbus*",
        "librbuscore*",
        "librtMessage*",
    ],
    "rdk-gstreamer-utils": [
        "librdkgstreamerutils*",
    ],
    "rdk-logger": [
        "librdkloggers*",
    ],
    "rdkat": [
        "librdkat*",
    ],
    "rdkcertconfig": [
        "libRdkCertLocator*",
        "libRdkCertSelector*",
    ],
    "rdkconfig": [
        "libcertconfig*",
    ],
    "rdkfwupgrader": [
        "librdkFwupdateMgr*",
        "librdksw_flash*",
        "librdksw_fwutils*",
        "librdksw_iarmIntf*",
        "librdksw_jsonparse*",
        "librdksw_rfcIntf*",
        "librdksw_upgrade*",
    ],
    "rdknativescript": [
        "libJSRuntimeContainer*",
        "libJSRuntimeJSC*",
        "libjsclib*",
    ],
    "rdkservices-comcast": [
        "libWPEFrameworkAnalyticsSiftBackend*",
        "libWPEFrameworkAuthService*",
        "libWPEFrameworkContentProtection*",
        "libWPEFrameworkControlTest*",
        "libWPEFrameworkDeviceBridge*",
        "libWPEFrameworkDeviceProvisioning*",
        "libWPEFrameworkDeviceProvisioningImplementation*",
        "libWPEFrameworkIPControl*",
        "libWPEFrameworkLinchPinClient*",
        "libWPEFrameworkPlaybackSync*",
        "libWPEFrameworkPrivacy*",
        "libWPEFrameworkSecManager*",
        "libWPEFrameworkStorageManagerCPC*",
        "libWPEFrameworkThunderTestClient*",
    ],
    "rdktrhal": [
        "librdktrhal*",
    ],
    "rdkversion": [
        "librdkversion*",
    ],
    "rdkwindowmanager": [
        "librdkwindowmanager*",
        "librdkwmextfireboltshell*",
        "librdkwmextfireboltsurface*",
        "librdkwmextfireboltwm*",
        "libwstplugin_rdkwmfireboltshell*",
        "libwstplugin_rdkwmfireboltsurface*",
        "libwstplugin_rdkwmfireboltwm*",
    ],
    "rfc": [
        "librfcapi*",
        "libtr181api*",
    ],
    "rialto": [
        "libRialtoClient*",
        "libRialtoServerManager*",
    ],
    "rialto-gstreamer": [
        "libgstrialtosinks*",
    ],
    "rialto-ocdm": [
        "libocdmRialto*",
    ],
    "rtcore": [
        "librtCoreExt*",
    ],
    "secauthn": [
        "libsec_authn*",
    ],
    "secclient": [
        "libMockSecClient*",
        "libSecClient*",
    ],
    "socprovapi": [
        "libSocProvApi*",
    ],
    "ssacpc-common": [
        "librdkssa*",
    ],
    "storagemanager": [
        "librdkstmgr*",
    ],
    "subttxrend-cc": [
        "libsubttxrend-cc*",
    ],
    "subttxrend-common": [
        "libsubttxrend-common*",
    ],
    "subttxrend-ctrl": [
        "libsubttxrend-ctrl*",
    ],
    "subttxrend-dbus": [
        "libsubttxrend-dbus*",
    ],
    "subttxrend-dvbsub": [
        "libsubttxrend-dvbsub*",
    ],
    "subttxrend-gfx": [
        "libsubttxrend-gfx*",
    ],
    "subttxrend-protocol": [
        "libsubttxrend-protocol*",
    ],
    "subttxrend-scte": [
        "libsubttxrend-scte*",
    ],
    "subttxrend-socksrc": [
        "libsubttxrend-socksrc*",
    ],
    "subttxrend-ttml": [
        "libsubttxrend-ttml*",
    ],
    "subttxrend-ttxt": [
        "libsubttxrend-ttxt*",
    ],
    "subttxrend-webvtt": [
        "libsubttxrend-webvtt*",
    ],
    "systimemgr": [
        "libsysTimeMgr*",
    ],
    "systimemgrfactory": [
        "libsystimerfactory*",
    ],
    "telemetry": [
        "libbulkdata*",
        "libccspinterface*",
        "libdcautil*",
        "libhttp*",
        "librbusmethod*",
        "libreportgen*",
        "libscheduler*",
        "libt2parser*",
        "libt2thunder_privacycontrol*",
        "libt2utils*",
        "libtelemetry_msgsender*",
        "libxconfclient*",
    ],
    "texttrack": [
        "libWPEFrameworkTextTrack*",
        "libWPEFrameworkTextTrackImplementation*",
    ],
    "tr69hostif": [
        "libparodusclient*",
    ],
    "tr69profiles": [
        "libtr69ProfileXcaliber*",
    ],
    "tts": [
        "libTTSClient*",
        "libTextToSpeechServiceClient*",
    ],
    "ttxdecoder": [
        "libttxdecoder*",
    ],
    "ucresolv": [
        "libucresolv*",
    ],
    "uwebsockets": [
        "libuWS*",
    ],
    "wdmp-c": [
        "libwdmp-c*",
    ],
    "webconfig-framework": [
        "libwebconfig_framework*",
    ],
    "webkitbrowser-plugin": [
        "libWPEFrameworkWebKitBrowser*",
        "libWPEFrameworkWebKitBrowserImpl*",
    ],
    "wifimetrics": [
        "libWPEFrameworkWifiMetrics*",
        "libWPEFrameworkWifiMetricsImpl*",
        "libwifimetrics*",
    ],
    "wpe-webkit": [
        "libWPEInjectedBundle*",
        "libWPEWebInspectorResources*",
        "libWPEWebKit-1.1*",
    ],
    "wpeframework": [
        "libWPEFrameworkCOM*",
        "libWPEFrameworkCore*",
        "libWPEFrameworkCryptalgo*",
        "libWPEFrameworkHibernate*",
        "libWPEFrameworkMessaging*",
        "libWPEFrameworkPlugins*",
        "libWPEFrameworkProxyStubs*",
        "libWPEFrameworkWebSocket*",
        # lib32 - arm7arch specific low-level modules
        "lib32-wpeframework*",
    ],
    "wpeframework-clientlibraries": [
        "libWPEFrameworkCryptography*",
        "libWPEFrameworkPowerController*",
        "libocdm*",
    ],
    "wrp-c": [
        "libwrp-c*",
    ],
    "xdial": [
        "libgdial-plat*",
        "libgdial-server*",
    ],
    "xr-voice-sdk": [
        "libxr-voice-sdk*",
    ],
    "cpeabs": [
    "libcpeabs*",
    ],

    "cjwt": [
        "libcjwt*",
    ],

    "commonutilities": [
        "libdwnlutil*",
        "libfwutils*",
        "libparsejson*",
        "libuploadutil*",
    ],

    "dobby-thunderplugin": [
        "libThunderPlugin*",
    ],

    "entservices-helpers": [
        "libWPEFrameworkHelpers*",
    ],

    "firebolt-cpp-client": [
        "libFireboltClient*",
    ],

    "firebolt-cpp-transport": [
        "libFireboltTransport*",
    ],

    "libchronyctl": [
        "libchronyctl*",
    ],

    "libledger": [
        "libledger*",
    ],

    "memcr": [
        "libencrypt*",
    ],

    "mpg123": [
        "libmpg123*",
        "libout123*",
        "libsyn123*",
        "output_dummy*",
        "output_pulse*",
    ],

    "networkstats": [
        "libWPEFrameworkNetworkConnectionStats*",
        "libWPEFrameworkNetworkConnectionStatsImplementation*",
        "libWPEFrameworkNetworkConnectionStatsProxy*",
    ],

    "reboot-manager": [
        "librebootnow*",
    ],

    "rtremote": [
        "librtRemote*",
    ],

    "uwebsockets": [
        "libuWS*",
    ],

    "webkitbrowser-plugin": [
        "libWPEFrameworkWebKitBrowser*",
        "libWPEFrameworkWebKitBrowserImpl*",
    ],

    "wpe-backend-rdk": [
        "libWPEBackend-default*",
        "libWPEBackend-headless*",
        "libWPEBackend-rdk*",
    ],

    "wpeframework-extensions": [
        "libWPEFrameworkExtensionsMarshalling*",
        "libWPEFrameworkPluginInitializerService*",
    ],
}


@dataclass
class stackFrame:
    index: int
    module: str
    function: str
    raw: str


@dataclass
class threadInfo:
    tid: str
    frames: List[stackFrame]
    signature: str = ""
    categories: Set[str] = field(default_factory=set)
    relevance_score: int = 0
    relation_score: int = 0
    relation_reasons: List[str] = field(default_factory=list)
    is_crashing: bool = False
    is_idle: bool = False
    cluster_id: str = ""
    duplicate_threads: List[str] = field(default_factory=list)
    summary: str = ""



class dmptxtHandler:
    """Handler for processing minidump stackwalk text files, extracting thread information."""
    skip_prefixes = ("OS|", "CPU|", "GPU|", "Crash|", "Module|")

    def handler_extract_crashed_thread_id(self, stack_txt: str) -> Optional[str]:
        """Identify the crashing thread from a stackwalk text dump.

        Detection order (highest confidence first):

        1. ``Crash|SIGNAL|address|thread_id`` header line — thread_id field.
        2. ``Thread X|Crashed`` marker line.
        3. Frame-level scan: first thread (by lowest numeric thread-id) whose
        frames contain a known crash-signal function (abort, raise,
        malloc_printerr, __pthread_kill, …).
        4. Returns ``None``; caller should fall back to thread 0 / first thread.

        The format supported covers both styles found in RDK minidump text files:
        - Header-based: ``Crash|SIGABRT|0xd45|0`` + ``Thread 0|Crashed``
        - Frame-only:   ``thread_id|frame|module|function|src|line|addr`` blocks
                        separated by ``----------END of thread X---------`` markers.

        Returns the thread id as a string (e.g. ``"5"``), or ``None``.

        Example (from the dump above):
        - Thread 5 contains abort → raise → __pthread_kill → malloc_printerr
        → gst_http_src_set_location (heap corruption in httpsrc).
        - Threads 0,1,2,… are blocking on futex/poll — they are not crashing.
        """
        for line in stack_txt.splitlines():
            stripped = line.strip()

            # --- Strategy 1: Crash| header (e.g. "Crash|SIGABRT|0xd45|0") ---
            if stripped.startswith("Crash|"):
                parts = stripped.split("|")
                if len(parts) >= 4:
                    tid = parts[3].strip()
                    if tid.lstrip("-").isdigit():
                        logger.debug("Crashing thread identified via Crash| header: thread %s", tid)
                        return tid

            # --- Strategy 2: "Thread X|Crashed" marker ---
            m = re.match(r"^Thread\s+(\d+)\s*\|\s*Crashed", stripped, re.IGNORECASE)
            if m:
                logger.debug("Crashing thread identified via Thread|Crashed marker: thread %s", m.group(1))
                return m.group(1)

        # --- Strategy 3: frame-level crash-function scan ---
        thread_frames: Dict[str, List[str]] = {}

        for line in stack_txt.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(self.skip_prefixes) or "|" not in stripped:
                continue
            parts = stripped.split("|")
            if len(parts) < 4:
                continue
            tid_raw = parts[0].strip()
            if not tid_raw.lstrip("-").isdigit():
                continue
            fn = parts[3].strip()
            if tid_raw not in thread_frames:
                thread_frames[tid_raw] = []
            thread_frames[tid_raw].append(fn)

        for tid in sorted(thread_frames, key=lambda x: int(x)):
            for fn in thread_frames[tid]:
                if fn in CRASH_SIGNAL_FUNCTIONS:
                    logger.debug(
                        "Crashing thread identified via frame scan (exact): thread %s, fn=%s", tid, fn
                    )
                    return tid
                fn_lower = fn.lower()
                if any(sig in fn_lower for sig in CRASH_SIGNAL_SUBSTRINGS):
                    logger.debug(
                        "Crashing thread identified via frame scan (substring): thread %s, fn=%s", tid, fn
                    )
                    return tid

        logger.debug("Could not identify crashing thread; caller should fall back to thread 0.")
        return None


    # Extract the callstack of the crashed thread from the stack text.
    # Supports two formats:
    #
    # Format A – header-based (stackwalk_server / minidump-stackwalk output):
    #   OS|Linux|0.0.0 Linux 5.4.210-amlogic ...
    #   CPU|arm|ARMv1 ...|4
    #   GPU|||
    #   Crash|SIGABRT|0xd45|0
    #   Module|0|/lib/libc.so.6|0x7f4c8c0000|0x7f4c9fffff|S
    #   Thread 0|Crashed
    #   0|/lib/libc.so.6|0x7f4c8f4f34|raise+0x24
    #   1|/lib/libc.so.6|0x7f4c8d9b88|abort+0x100
    #
    # Format B – frame-only blocks (RDK stack portal export):
    #   5|0|libc.so.6|__pthread_kill_implementation|...|43|0x3
    #   5|1|libc.so.6|raise|...|26|0x5
    #   5|2|libc.so.6|abort|...|79|0x5
    #   ----------END of thread 5---------
    #   0|0|libc.so.6|__libc_do_syscall|||0x3
    #   ----------END of thread 0---------
    def handler_extract_crashed_thread(self, content_type: str, stack_txt: str) -> List[str]:

        if content_type == "registers":
            # New format: return the entire crashed thread section including crash reason and address lines.
            crashedSection = []
            inCrashedThread = False
            crash_reason_line = None
            crash_address_line = None

            for line in stack_txt.splitlines():
                stripped = line.strip()
                if stripped.lower().startswith("crash reason:") and crash_reason_line is None:
                    crash_reason_line = stripped
                if stripped.lower().startswith("crash address:") and crash_address_line is None:
                    crash_address_line = stripped
                if re.match(r'^Thread\s+\d+\s*\(crashed\)', stripped, re.IGNORECASE):
                    inCrashedThread = True
                    continue
                if inCrashedThread and re.match(r'^Thread\s+\d+', stripped, re.IGNORECASE):
                    break
                if inCrashedThread and not line.strip().startswith("Found by"):
                    crashedSection.append(line)

            if crash_reason_line:
                crashedSection.insert(0, crash_reason_line)
            if crash_address_line:
                crashedSection.insert(1, crash_address_line)

            logger.info("Extracted %d lines for crashed thread section", len(crashedSection))
            return crashedSection

        else:
            data_lines = [
                line for line in stack_txt.splitlines()
                if not line.startswith(self.skip_prefixes) and "|" in line
            ]
            if not data_lines:
                return []

            # Identify the crashing thread; fall back to the first thread seen.
            thread_prefix = self.handler_extract_crashed_thread_id(stack_txt)
            if thread_prefix is None:
                thread_prefix = data_lines[0].split("|", 1)[0]
                logger.debug(
                    "No crash signals detected; using first thread as primary: thread %s", thread_prefix
                )

            callstack = [line for line in data_lines if line.startswith(f"{thread_prefix}|")]
            logger.info(
                "Extracted %d frames for crashing thread %s", len(callstack), thread_prefix
            )
            return callstack


    def handler_extract_module_from_path(self, source_file):
        """
        Extracts the module name from a source file path.
        For example source_file looks like this /usr/src/debug/aamp/3.3.6e-r0/git/middleware/drm/ocdm/opencdmsessionadapter.cpp
        we need to extract the module name which is right after the /usr/src/debug that is aamp in this case. If the source_file is empty or "unknown", returns None.
        """
        if not source_file or source_file.lower() == "unknown":
            return None
        normalized = os.path.normpath(source_file)
        prefix = "/usr/src/debug/"
        if normalized.startswith(prefix):
            remainder = normalized[len(prefix):]
            module = remainder.split("/")[0]
            return module if module else None
        return None

    def handler_extract_module_from_rdk(self, module):
        """
        Returns the repo/component name if the module matches any pattern in RDK_COMPONENT_REPO_NAME.
        Otherwise, returns the original module name.
        """
        if module and module.lower() != "unknown":
            for repo_name, patterns in RDK_COMPONENT_REPO_NAME.items():
                if any(fnmatch.fnmatch(module.lower(), pattern.lower()) for pattern in patterns):
                    return repo_name
        return module


    def handler_is_low_level_module(self, module_name: str) -> bool:
        if not module_name:
            return False
        return any(fnmatch.fnmatch(module_name.lower(), pattern.lower()) for pattern in LOW_LEVEL_MODULES)


    def handler_extract_crashed_thread_components(self, content_type: str, stack_txt: str, fallback_frame_count: int = 3):
        """
        Extracts impacted modules and mapping files from crash traces securely.
        Optimized for concurrent, high-availability multi-tenant pipelines.
        """
        seen = {}
        result = {}
        logger.info("Extracting impacted components from crashed thread frames, content_type=%s", content_type)

        if content_type == "registers":
            in_crashed_thread = False
            for line in stack_txt.splitlines():
                stripped = line.strip()
                
                # FIXED: Corrected single-escape validation tracking
                thread_match = re.match(r'^Thread\s+(\d+)\s*\((crashed)\)', stripped, re.IGNORECASE)
                if thread_match:
                    in_crashed_thread = True
                    continue
                if in_crashed_thread and re.match(r'^Thread\s+\d+', stripped, re.IGNORECASE):
                    break
                if not in_crashed_thread:
                    continue
                    
                frame_match = re.match(r'^\s*(\d+)\s{2,}([^!]+)!(.+)$', line)
                if not frame_match:
                    continue
                    
                module = frame_match.group(2).strip()
                func_and_src = frame_match.group(3).strip()
                
                src_match = re.search(r'\[(.*):(\d+)', func_and_src)
                if src_match:
                    function_name = func_and_src[:src_match.start()].strip()
                    source_file = src_match.group(1).strip()
                    source_line = src_match.group(2).strip()
                else:
                    function_name = func_and_src
                    source_file = ""
                    source_line = ""
                    
                clean_module = self.handler_extract_module_from_path(source_file)
                if not clean_module or not source_file:
                    continue
                # Support wildcard and exact matching for LOW_LEVEL_MODULES
                if self.handler_is_low_level_module(clean_module):
                    continue

                line_no = int(source_line) if source_line else None
                key = (source_file, source_line, function_name)
                
                if clean_module not in seen:
                    seen[clean_module] = set()
                    result[clean_module] = []
                    
                if key not in seen[clean_module]:
                    seen[clean_module].add(key)
                    result[clean_module].append({
                        "file": source_file,
                        "line": line_no,
                        "function": function_name or None,
                    })
            return result
        else:
            crash_tid = self.handler_extract_crashed_thread_id(stack_txt)
            logger.info("Extracting components from non-registers format; crashing thread identified as %s", crash_tid or "None")
            crashed_frames = []
            
            lines = stack_txt.splitlines()
            for line in lines:
                if line.startswith(self.skip_prefixes) or not line.strip():
                    continue
                if "|" not in line:
                    continue
                parts = line.split("|")
                if len(parts) < 6:
                    continue
                tid_raw = parts[0].strip()
                # Only process frames from the crashed thread
                if crash_tid is None or str(tid_raw) != str(crash_tid):
                    continue

                module        = parts[2].strip()
                function_name = parts[3].strip()
                source_file   = parts[4].strip()
                source_line   = parts[5].strip()
                # Use only the original module name for grouping and output
                logger.info("Processing frame details: module=%s, function=%s, source_file=%s",
                             module, function_name, source_file)
                crashed_frames.append({
                    "module": module,
                    "file": source_file,
                    "line": source_line,
                    "function": function_name,
                })

                rdk_component = self.handler_extract_module_from_path(source_file)
                if not rdk_component:
                    continue

                if self.handler_is_low_level_module(rdk_component):
                    continue

                rdk_component = self.handler_extract_module_from_rdk(rdk_component)
                if not rdk_component:
                    continue

                line_no = int(source_line) if source_line and source_line.isdigit() else None
                key = (source_file, function_name, line_no)
                
                if rdk_component not in seen:
                    logger.info("Initializing tracking for RDK component '%s'", rdk_component)
                    seen[rdk_component] = set()
                    result[rdk_component] = []
                if key not in seen[rdk_component]:
                    logger.info("Adding new impacted frame for RDK component '%s': %s", rdk_component, key)
                    seen[rdk_component].add(key)
                    result[rdk_component].append({
                        "file": source_file,
                        "function": function_name,
                        "line": line_no,
                    })
                    
            logger.info("Extracted impacted components count metadata: %s", {mod: len(frames) for mod, frames in result.items()})
            return result


    def handler_extract_other_threads_components(self, content_type: str, stack_txt: str) -> Dict[str, List[Dict[str, Any]]]:     
        """
        Extracts impacted modules and source files from non-crashed threads safely.
        Includes explicit de-duplication and robust index checks.
        """
        result = {}
        seen_keys = {}  # Dynamic de-duplication layer tracking per module
        
        threads_details = self.handler_analyze_threads(content_type, stack_txt)
        if not threads_details:
            logger.info("No non-crashing threads found for component extraction.")
            return result
        
        top_threads = threads_details.get("top_threads", [])
        logger.info("Top threads identified: %s", top_threads)

        # Safely retrieve list. Fallback to an empty list to avoid iteration errors.
        selected_frame_lines = threads_details.get("selected_frame_lines", [])
        if not isinstance(selected_frame_lines, list):
            logger.warning("Expected 'selected_frame_lines' to be a list, received %s", type(selected_frame_lines))
            return result

        logger.info("Extracting components from %d non-crashing thread frames", len(selected_frame_lines))
        

        if content_type == "registers":
            frame_pattern = re.compile(r'^\s*(\d+)\s{2,}([^!]+)!(.+)$')

            for block in selected_frame_lines:
                if not block or not isinstance(block, str):
                    continue

                first_line = block.splitlines()[0].strip()
                m = frame_pattern.match(first_line)
                if not m:
                    continue

                module = m.group(2).strip()
                func_and_src = m.group(3).strip()

                src_match = re.search(r'\[(.*):(\d+)', func_and_src)
                if src_match:
                    function_name = func_and_src[:src_match.start()].strip()
                    source_file = src_match.group(1).strip()
                    source_line = src_match.group(2).strip()
                else:
                    function_name = func_and_src
                    source_file = ""
                    source_line = ""

                rdk_component = self.handler_extract_module_from_path(source_file)
                if not rdk_component or not source_file:
                    continue
                if self.handler_is_low_level_module(rdk_component):
                    continue

                line_no = int(source_line) if source_line.isdigit() else None
                frame_dedup_key = (source_file, line_no, function_name)

                if rdk_component not in seen_keys:
                    seen_keys[rdk_component] = set()
                    result[rdk_component] = []

                if frame_dedup_key not in seen_keys[rdk_component]:
                    seen_keys[rdk_component].add(frame_dedup_key)
                    result[rdk_component].append({
                        "file": source_file,
                        "line": line_no,
                        "function": function_name or None,
                    })

            return {mod: frames for mod, frames in result.items() if frames}

        else:
            for line in selected_frame_lines:
                # 1. Clean line check preprocessing guards
                if not line or not isinstance(line, str):
                    continue
                if line.startswith(self.skip_prefixes) or not line.strip():
                    continue
                if "|" not in line:
                    continue
                    
                try:
                    parts = line.split("|")
                    if len(parts) < 6:
                        continue
                        
                    module        = parts[2].strip()
                    function_name = parts[3].strip()
                    source_file   = parts[4].strip()
                    source_line   = parts[5].strip()
                    
                    # 2. Extract and resolve target component module string
                    rdk_component = self.handler_extract_module_from_path(source_file)
                    
                    logger.debug("Processing non-crashing thread frame: module=%s, function=%s, source_file=%s, rdk_component=%s",
                                module, function_name, source_file, rdk_component)
                    
                    # 3. Defensive isolation bounds filters
                    if not rdk_component or not source_file:
                        continue
                    if self.handler_is_low_level_module(rdk_component):
                        continue
                        
                    # 4. Safe structural data conversions
                    line_no = None
                    if source_line and source_line.isdigit():
                        line_no = int(source_line)
                        
                    # 5. Multi-thread de-duplication checkpoint
                    frame_dedup_key = (source_file, line_no, function_name)
                    
                    if rdk_component not in seen_keys:
                        seen_keys[rdk_component] = set()
                        result[rdk_component] = []
                        
                    if frame_dedup_key not in seen_keys[rdk_component]:
                        seen_keys[rdk_component].add(frame_dedup_key)
                        result[rdk_component].append({
                            "file": source_file,
                            "line": line_no,
                            "function": function_name or None,
                        })
                        
                except Exception as e:
                    logger.error("Skipping unparseable frame line [%s] due to parsing exception: %s", line, e)
                    continue

            # 6. Build clean response payload stripping out empty records
            final_output = {rdk_component: frames for rdk_component, frames in result.items() if frames}
            
            logger.info("Successfully extracted components from %d other modules: %s", 
                        len(final_output), list(final_output.keys()))
                        
            return final_output



    def handler_extract_other_threads(self, content_type: str, stack_txt: str) -> Dict[str, List[str]] | None:
        """Extract all threads from a stackwalk text, excluding the crashing thread.

        Returns a dict of thread_id -> list of raw pipe-delimited frame lines,
        or None if no non-crashing frame data is found.
        The crashing thread is excluded so callers focus on the supporting threads
        (waiting, blocked, idle) without duplicating the crash context already
        handled by handler_extract_crashed_thread_id.
        """
        if content_type == "registers":
            # New format: extract all threads with their register dumps and "Found by" annotations,
            # excluding the crashing thread.
            threads = defaultdict(list)
            current_thread = None
            in_crashed_thread = False

            for line in stack_txt.splitlines():
                stripped = line.strip()
                thread_match = re.match(r'^Thread\s+(\d+)', stripped, re.IGNORECASE)
                if thread_match:
                    current_thread = thread_match.group(1)
                    in_crashed_thread = re.search(r'\(crashed\)', stripped, re.IGNORECASE) is not None
                    continue

                if current_thread and not in_crashed_thread and not line.strip().startswith("Found by"):
                    threads[current_thread].append(line)

            if not threads:
                logger.debug("handler_extract_other_threads: no non-crashing threads found in registers format")
                return None

            logger.debug(
                "handler_extract_other_threads: extracted %d non-crashing thread(s) in registers format: %s",
                len(threads), sorted(threads.keys(), key=lambda x: int(x)),
            )
            return dict(threads)
        else:
            # Identify the crashing thread so we can exclude it.
            crashing_tid = self.handler_extract_crashed_thread_id(stack_txt)
            if crashing_tid:
                logger.debug("handler_extract_other_threads: excluding crashing thread %s", crashing_tid)

            raw_threads: Dict[str, List[str]] = {}
            for line in stack_txt.splitlines():
                s = line.strip()
                if not s or s.startswith(self.skip_prefixes) or "|" not in s:
                    continue
                parts = s.split("|")
                if len(parts) < 4:
                    continue
                tid = parts[0].strip()
                if not tid.lstrip("-").isdigit():
                    continue
                if tid == crashing_tid:
                    continue  # skip crashing thread — handled separately
                raw_threads.setdefault(tid, []).append(s)

            if not raw_threads:
                logger.debug("handler_extract_other_threads: no non-crashing threads found")
                return None

            logger.debug(
                "handler_extract_other_threads: extracted %d non-crashing thread(s): %s",
                len(raw_threads), sorted(raw_threads.keys(), key=lambda x: int(x)),
            )
            return raw_threads
    

    def handler_normalize_function(self, method: str) -> str:
        if not method:
            logger.error("handler_normalize_function: empty method name")
            return ""

        method = method.lower()
        method = re.sub(r"<.*?>", "", method)

        method_prefixes = [
            "__gi___",
            "___",
            "__",
        ]

        for prefix in method_prefixes:
            if method.startswith(prefix):
                method = method[len(prefix):]

        method = re.sub(r"\(.*\)", "", method)
        method = method.strip()
        return method


    def handlerParseRegisterData(self, stack_txt: str) -> Dict[str, threadInfo]:
        """Parse the human-readable minidump format (content_type=='registers').

        Frame lines follow the pattern:
            <idx>  <module>!<function> [source : line + offset]
        Thread headers follow:
            Thread N (crashed) / Thread N
        Register lines are bundled into each frame's raw field so that
        selected_frame_lines carries both frame headers and register dumps.
        'Found by:' annotations are skipped.
        """
        logger.info("Parsing register-format stack text to extract threads and frames")

        threadFrames: Dict[str, List[stackFrame]] = defaultdict(list)
        crashedTid = None
        currentTid = None

        framePattern = re.compile(r'^\s*(\d+)\s{2,}(.+?)\s+\+\s+(0x[0-9a-fA-F]+)$')
        registerPattern = re.compile(r'\b(?:r\d+|fp|sp|lr|pc)\s*=\s*0x[0-9a-fA-F]+')

        # Pending frame accumulator — collects register lines before committing.
        pendingHeader: Optional[str] = None
        pendingTid: Optional[str] = None
        pendingIdx: int = -1
        pendingModule: str = ""
        pendingFunc: str = ""
        pendingRegs: List[str] = []

        def commitPending() -> None:
            if pendingHeader is None or pendingTid is None:
                return
            rawFull = pendingHeader if not pendingRegs else pendingHeader + "\n" + "\n".join(pendingRegs)
            threadFrames[pendingTid].append(
                stackFrame(index=pendingIdx, module=pendingModule, function=pendingFunc, raw=rawFull)
            )

        for line in stack_txt.splitlines():
            stripped = line.strip()
            if not stripped:
                continue

            threadMatch = re.match(r'^Thread\s+(\d+)', stripped, re.IGNORECASE)
            if threadMatch:
                commitPending()
                pendingHeader = None
                pendingRegs = []
                currentTid = threadMatch.group(1)
                if re.search(r'\(crashed\)', stripped, re.IGNORECASE):
                    crashedTid = currentTid
                continue

            if currentTid is None:
                continue

            if stripped.startswith("Found by"):
                continue

            frameMatch = framePattern.match(line)
            if frameMatch:
                commitPending()
                try:
                    pendingIdx = int(frameMatch.group(1))
                except Exception:
                    pendingIdx = -1
                pendingModule = frameMatch.group(2).strip()
                pendingFunc = f"+ {frameMatch.group(3).strip()}"
                pendingHeader = line.rstrip()
                pendingTid = currentTid
                pendingRegs = []
            elif pendingHeader is not None and registerPattern.search(line):
                pendingRegs.append(line.rstrip())

        commitPending()

        result = {}
        for tid, frames in threadFrames.items():
            frames.sort(key=lambda x: x.index)
            result[tid] = threadInfo(tid=tid, frames=frames)
            if tid == crashedTid:
                result[tid].is_crashing = True

        return result


    def handler_parse_dmp_data(self, stack_txt: str) -> Dict[str, threadInfo]:
        logger.info("Parsing stack text to extract threads and frames")

        threads: Dict[str, List[stackFrame]] = defaultdict(list)

        for line in stack_txt.splitlines():
            s = line.strip()
            if not s:
                continue

            if "|" not in s:
                continue

            parts = s.split("|")

            if len(parts) < 4:
                continue

            tid = parts[0].strip()

            if not tid.isdigit():
                continue

            try:
                frame_idx = int(parts[1])
            except Exception:
                frame_idx = -1

            module = parts[2].strip()
            function = parts[3].strip()

            frame = stackFrame(
                index=frame_idx,
                module=module,
                function=function,
                raw=s,
            )

            threads[tid].append(frame)

        result = {}
        for tid, frames in threads.items():
            frames.sort(key=lambda x: x.index)
            result[tid] = threadInfo(
                tid=tid,
                frames=frames,
            )

        return result


    def handler_detect_crash_thread(self, threads: Dict[str, threadInfo]) -> Optional[str]:
        logger.info("Detecting crashing thread based on known crash signal functions")
        best_tid = None
        best_score = -1

        for tid, t in threads.items():
            score = 0
            top_frames = t.frames[:5]

            for f in top_frames:
                fn = self.handler_normalize_function(f.function)
                if "unlink_chunk" in fn:
                    score += 100
                if "free" in fn:
                    score += 50
                if "abort" in fn:
                    score += 50
                if "segfault" in fn:
                    score += 50
                if "_int_free" in fn:
                    score += 80

            if score > best_score:
                best_score = score
                best_tid = tid

        return best_tid


    def handler_thread_component_hint(self, thread: threadInfo) -> str:
        """
        Try to identify the dominant plugin/component for diversification.
        """
        for frame in thread.frames[:15]:
            feats = self.handler_extract_frame_features(frame)

            # Prefer source component if meaningful
            comp = feats.get("source_component")
            if comp and comp not in {"wpeframework", "glibc"}:
                return comp

            # Fallback: plugin module name
            mod = (frame.module or "").lower()
            if "libwpeframework" in mod and ".so" in mod:
                mod = mod.replace("lib", "").replace(".so.4.4.1", "").replace(".so", "")
                if mod and mod != "wpeframeworkcore":
                    return mod

            sym = feats.get("symbol", {})
            classes = sym.get("classes", set())
            if classes:
                cls = sorted(classes)[0]
                if cls not in {"thread", "event", "criticalsection", "service", "controller"}:
                    return cls

        return "generic"


    def handler_thread_diversity_hint(self, thread: threadInfo) -> str:
        """
        Infer a diversity key for final thread selection.

        Priority:
        1. specific plugin SO/module identity
        2. plugin-specific class/method
        3. meaningful source component
        4. framework fallback
        """
        generic_components = {
            "wpeframework",
            "glibc",
            "plugins",
            "core",
            "com",
            "generic",
            "",
        }

        generic_plugin_mods = {
            "core",
            "plugins",
            "proxystubs",
            "definitions",
            "marshalling",
            "com",
            "messaging",
            "websocket",
        }

        generic_classes = {
            "thread",
            "event",
            "criticalsection",
            "service",
            "controller",
            "communicator",
            "minion",
            "executor",
            "remoteconnectionmap",
            "serviceadministrator",
            "statetrigger",
        }

        low_level_modules = {
            "libc.so.6",
            "libpthread.so.0",
            "ld-linux-armhf.so.3",
            "linux-gate.so",
        }

        best_component_hint = None
        best_framework_hint = None

        # Scan deeper because plugin identity appears after common wait/RPC frames
        for frame in thread.frames[:20]:
            feats = self.handler_extract_frame_features(frame)
            mod = (frame.module or "").lower()
            comp = (feats.get("source_component") or "").lower()
            sym = feats.get("symbol", {})
            classes = sym.get("classes", set())
            method = sym.get("method", "")

            # -------------------------------------------------
            # 1) Strongest signal: specific libWPEFramework plugin SO
            # -------------------------------------------------
            if "libwpeframework" in mod and ".so" in mod:
                short_mod = mod
                short_mod = short_mod.replace("lib", "")
                short_mod = re.sub(r"\.so(\..*)?$", "", short_mod)
                short_mod = short_mod.replace("wpeframework", "")
                short_mod = short_mod.strip("_-").lower()

                if short_mod and short_mod not in generic_plugin_mods:
                    return f"plugin:{short_mod}"

            # -------------------------------------------------
            # 2) Plugin-specific class + lifecycle method
            # -------------------------------------------------
            if classes:
                cls = sorted(classes)[0].lower()
                if cls not in generic_classes and cls not in generic_components:
                    if method in {
                        "initialize", "activate", "instantiate",
                        "create", "register", "open", "closed", "close"
                    }:
                        return f"class:{cls}:{method}"
                    if best_component_hint is None:
                        best_component_hint = f"class:{cls}"

            # -------------------------------------------------
            # 3) Meaningful source component
            # -------------------------------------------------
            if comp and comp not in generic_components and comp not in low_level_modules:
                if best_component_hint is None:
                    best_component_hint = f"component:{comp}"

            # -------------------------------------------------
            # 4) Framework fallback (only if nothing more specific exists)
            # -------------------------------------------------
            fn = self.handler_normalize_function(frame.function)
            if fn:
                if best_framework_hint is None:
                    if "remoteconnectionmap" in fn:
                        best_framework_hint = "framework:remoteconnectionmap"
                    elif "job::invoke" in fn or "invoke" in fn:
                        best_framework_hint = "framework:rpcinvoke"
                    elif "service::activate" in fn or "activate" in fn:
                        best_framework_hint = "framework:activate"
                    elif "instantiate" in fn:
                        best_framework_hint = "framework:instantiate"
                    elif "socketport" in fn:
                        best_framework_hint = "framework:socketport"
                    elif "resourcemonitor" in fn:
                        best_framework_hint = "framework:resourcemonitor"

        return best_component_hint or best_framework_hint or "generic"


    def handler_select_diverse_threads(
        self,
        candidates: List[threadInfo],
    ) -> List[threadInfo]:
        """
        Diversity-aware final selection.

        Strategy:
        Phase 1: take highest-scoring non-idle threads, but try to diversify by hint
        Phase 2: add idle-but-related threads, again preferring new diversity hints
        Phase 3: if slots still remain, fill by raw score

        This prevents:
        - many similar wait/instantiate threads dominating
        - plugin-distinguishing threads (e.g. NetworkManager / CloudStore)
            from being pushed out
        """
        if not candidates:
            return []

        # Split by idle state
        non_idle = [t for t in candidates if not t.is_idle]

        idle_related = sorted(
            [t for t in candidates if t.is_idle],
            key=self.handler_idle_priority_key,
            reverse=True,
        )

        # Already ranked order is respected
        selected: List[threadInfo] = []
        seen_hints = set()

        def try_add_from(pool: List[threadInfo]) -> None:
            nonlocal selected, seen_hints

            # Pass A: prefer new diversity hints
            for t in pool:
                if t.tid in {x.tid for x in selected}:
                    continue

                hint = self.handler_thread_diversity_hint(t)
                if hint not in seen_hints:
                    selected.append(t)
                    seen_hints.add(hint)

            # Pass B: fill remaining by score order
            for t in pool:
                if t.tid in {x.tid for x in selected}:
                    continue
                selected.append(t)

        # Phase 1: non-idle first
        try_add_from(non_idle)

        # Phase 2: idle but related
        try_add_from(idle_related)

        return selected


    def handler_classify_thread_categories(self, thread: threadInfo):
        logger.info("Classifying thread %s into semantic categories based on frame functions", thread.tid)
        categories = set()

        for frame in thread.frames[:SEMANTIC_FRAME_LIMIT]:
            fn = self.handler_normalize_function(frame.function)
            logger.info("Analyzing frame for categorization: fn=%s, module=%s", fn, frame.module)
            mod = frame.module.lower()

            combined = f"{fn} {mod}"

            for category, patterns in SEMANTIC_PATTERNS.items():
                for p in patterns:
                    if p in combined:
                        categories.add(category)
                        break

        thread.categories = categories



    def handler_semantic_token(self, frame: stackFrame) -> str:
        logger.info("Generating semantic token for frame: %s", frame.function)

        fn = self.handler_normalize_function(frame.function)
        combined = f"{fn} {frame.module.lower()}"
        matched = []
        for category, patterns in SEMANTIC_PATTERNS.items():
            for p in patterns:
                if p in combined:
                    matched.append(category)
                    break

        # Strip 'systemmodule' from multi-category tokens — it is infrastructure
        # noise (libc/libpthread frames) that appears in almost every thread and
        # makes signatures indistinct.  Only fall back to it when nothing else
        # matched so we still get some token for pure-libc frames.
        signal_categories = [c for c in matched if c != "systemmodule"]
        if signal_categories:
            return "+".join(sorted(signal_categories))

        # Pure systemmodule frame (e.g. start_thread, clone, __libc_do_syscall):
        # use the function name for differentiation rather than the generic label.
        if fn:
            return fn[:24]
        return "unknown"


    def handler_build_signature(self, thread: threadInfo):
        logger.info("Building signature for thread %s", thread.tid)

        tokens = []
        for frame in thread.frames[:SIGNATURE_DEPTH]:
            tok = self.handler_semantic_token(frame)
            if tok:
                tokens.append(tok)

        thread.signature = "|".join(tokens)


    def handler_detect_idle_thread(self, thread: threadInfo):
        logger.info("Detecting idle thread: %s", thread.tid)

        top = [
            self.handler_normalize_function(f.function)
            for f in thread.frames[:4]
        ]

        noise_count = sum(
            1
            for t in top
            if any(n in t for n in NOISE_TOP_FRAMES)
        )

        if noise_count >= 2:
            suspicious = {
                "allocator",
                "crash",
                "destructor",
            }

            if not (thread.categories & suspicious):
                thread.is_idle = True


    def handler_score_thread(self, thread: threadInfo):
        logger.info("Scoring thread %s", thread.tid)
        score = 0
        for category in thread.categories:
            score += CATEGORY_WEIGHTS.get(category, 0)

        if thread.is_crashing:
            score += 200

        if thread.is_idle:
            score -= 100

        # deeper inspection

        for frame in thread.frames[:12]:
            fn = self.handler_normalize_function(frame.function)
            if "unlink_chunk" in fn:
                score += 150
            if "_int_free" in fn:
                score += 120
            if "double_free" in fn:
                score += 200
            if "corrupt" in fn:
                score += 200
            if "_fini" in fn:
                score += 40

        thread.relevance_score = score


    def handler_cluster_threads(self,
        threads: Dict[str, threadInfo],
    ):
        logger.info("Clustering threads based on signature similarity")
        clusters = defaultdict(list)

        for tid, t in threads.items():
            hint = self.handler_thread_diversity_hint(t)
            cluster_key = (t.signature, hint)
            clusters[cluster_key].append(t)

        representatives = {}
        cluster_idx = 0

        for cluster_key, group in clusters.items():
            signature, hint = cluster_key
            logger.info(
                "Cluster key signature=%s hint=%s members=%s",
                signature,
                hint,
                [t.tid for t in group],
            )


            cluster_id = f"C{cluster_idx}"
            cluster_idx += 1

            rep = sorted(
                group,
                key=lambda x: (
                    getattr(x, "relation_score", 0),
                    x.relevance_score,
                ),
                reverse=True,
            )[0]


            rep.cluster_id = cluster_id
            rep.duplicate_threads = [
                t.tid
                for t in group
                if t.tid != rep.tid
            ]

            representatives[rep.tid] = rep

        return representatives



    def handler_correlate_threads(self,
        reps: Dict[str, threadInfo],
    ):
        logger.info("Correlating threads based on shared categories")
        tids = list(reps.keys())

        for i in range(len(tids)):
            for j in range(i + 1, len(tids)):

                a = reps[tids[i]]
                b = reps[tids[j]]

                shared = a.categories & b.categories

                if "allocator" in shared:
                    a.relevance_score += 20
                    b.relevance_score += 20

                if "media" in shared:
                    a.relevance_score += 10
                    b.relevance_score += 10

                if "network" in shared:
                    a.relevance_score += 5
                    b.relevance_score += 5

    def handler_summarize_thread(self, thread: threadInfo):
        logger.info("Summarizing thread %s idle=%s relevance_score=%s relation_score=%s", thread.tid, thread.is_idle, thread.relevance_score, getattr(thread, 'relation_score', 0))
        parts = []

        if thread.is_crashing:
            parts.append("crash-thread")

        if thread.is_idle:
            parts.append("idle")

        if thread.categories:
            parts.append("categories=" + ",".join(sorted(thread.categories)))

        parts.append(f"score={thread.relevance_score}")
        parts.append(f"relation_score={getattr(thread, 'relation_score', 0)}")

        relation_reasons = getattr(thread, "relation_reasons", [])
        if relation_reasons:
            parts.append("relation=" + ",".join(relation_reasons[:5]))

        if thread.duplicate_threads:
            parts.append(f"duplicates={thread.duplicate_threads}")

        thread.summary = "; ".join(parts)


    def handler_split_symbol(self, function_name: str) -> Dict[str, Any]:
        """
        Parse a C++ function symbol into useful relevance tokens.
        Example:
            WPEFramework::Core::SocketPort::Closed()
        =>
            {
                "full": "wpeframework::core::socketport::closed",
                "method": "closed",
                "classes": {"socketport"},
                "namespaces": {"wpeframework", "core"},
                "tokens": {"wpeframework", "core", "socketport", "closed"}
            }
        """
        if not function_name:
            return {
                "full": "",
                "method": "",
                "classes": set(),
                "namespaces": set(),
                "tokens": set(),
            }

        fn = function_name.strip()
        fn = re.sub(r"\(.*?\)", "", fn)       # remove arg list
        fn = re.sub(r"<.*?>", "", fn)         # remove templates
        fn = fn.strip(": ").strip()

        raw_parts = [p.strip().lower() for p in fn.split("::") if p.strip()]
        if not raw_parts:
            return {
                "full": "",
                "method": "",
                "classes": set(),
                "namespaces": set(),
                "tokens": set(),
            }

        method = raw_parts[-1]
        namespaces = set(raw_parts[:-2]) if len(raw_parts) >= 3 else set(raw_parts[:-1])
        classes = {raw_parts[-2]} if len(raw_parts) >= 2 else set()
        tokens = set(raw_parts)

        return {
            "full": "::".join(raw_parts),
            "method": method,
            "classes": classes,
            "namespaces": namespaces,
            "tokens": tokens,
        }


    def handler_extract_frame_features(self, frame: stackFrame) -> Dict[str, Any]:
        fn_norm = self.handler_normalize_function(frame.function)
        symbol = self.handler_split_symbol(frame.function)

        source_file = ""
        source_line = None

        # For pipe format, raw usually contains: tid|idx|module|function|source|line
        if "|" in frame.raw:
            parts = frame.raw.split("|")
            if len(parts) >= 6:
                source_file = parts[4].strip()
                raw_line = parts[5].strip()
                source_line = int(raw_line) if raw_line.isdigit() else None
        else:
            # registers format: try [source:line]
            m = re.search(r'\[([^\]:]+(?:/[^:\]]+)*)\s*:\s*(\d+)', frame.raw)
            if m:
                source_file = m.group(1).strip()
                source_line = int(m.group(2))

        source_component = ""
        if source_file:
            source_component = self.handler_extract_module_from_path(source_file)

        method = symbol["method"]
        lifecycle_verbs = {method} if method in LIFECYCLE_INVERSES else set()

        sync_tokens = {
            tok for tok in symbol["tokens"]
            if any(h in tok for h in SYNC_HINTS)
        }

        flow_tokens = {
            tok for tok in symbol["tokens"]
            if any(h in tok for h in FLOW_HINTS)
        }

        return {
            "module": (frame.module or "").lower(),
            "function_norm": fn_norm,
            "symbol": symbol,
            "source_file": source_file,
            "source_line": source_line,
            "source_component": source_component,
            "lifecycle_verbs": lifecycle_verbs,
            "sync_tokens": sync_tokens,
            "flow_tokens": flow_tokens,
        }


    def handler_build_crash_context(self, crash_thread: threadInfo) -> Dict[str, Any]:
        ctx = {
            "modules": set(),
            "source_components": set(),
            "source_files": set(),
            "functions": set(),
            "methods": set(),
            "classes": set(),
            "namespaces": set(),
            "lifecycle_verbs": set(),
            "sync_tokens": set(),
            "flow_tokens": set(),
            "top_frames": [],
        }
        for frame in crash_thread.frames[:12]:
            feats = self.handler_extract_frame_features(frame)

            ctx["modules"].add(feats["module"])
            if feats["source_component"]:
                ctx["source_components"].add(feats["source_component"])
            if feats["source_file"]:
                ctx["source_files"].add(feats["source_file"])

            if feats["function_norm"]:
                ctx["functions"].add(feats["function_norm"])

            symbol = feats["symbol"]
            if symbol["method"]:
                ctx["methods"].add(symbol["method"])
            ctx["classes"].update(symbol["classes"])
            ctx["namespaces"].update(symbol["namespaces"])

            ctx["lifecycle_verbs"].update(feats["lifecycle_verbs"])
            ctx["sync_tokens"].update(feats["sync_tokens"])
            ctx["flow_tokens"].update(feats["flow_tokens"])

            ctx["top_frames"].append(feats)

        return ctx


    def handler_idle_priority_key(self, thread: threadInfo):
        """
        Higher priority for idle-but-related threads that expose plugin/component identity.
        """
        hint = self.handler_thread_diversity_hint(thread)

        plugin_bonus = 0
        if hint.startswith("plugin:"):
            plugin_bonus = 100
        elif hint.startswith("component:"):
            plugin_bonus = 70
        elif hint.startswith("class:"):
            plugin_bonus = 40

        return (
            plugin_bonus,
            getattr(thread, "relation_score", 0),
            thread.relevance_score,
        )

    def handler_score_thread_against_crash(
        self,
        thread: threadInfo,
        crash_ctx: Dict[str, Any],
    ) -> tuple[int, List[str]]:
        """
        Score a non-crash thread for relevance relative to the crashed thread.
        Returns: (relation_score, reasons)
        """
        score = 0
        reasons = []

        matched_modules = set()
        matched_components = set()
        matched_classes = set()
        matched_methods = set()
        matched_source_files = set()
        inverse_pairs = []
        matched_flow = set()
        matched_sync = set()
        matched_namespaces = set()

        thread_methods = set()

        for frame in thread.frames[:15]:
            feats = self.handler_extract_frame_features(frame)
            sym = feats["symbol"]
            method = sym["method"]
            if method:
                thread_methods.add(method)

            # 1) same source file => strongest signal
            if feats["source_file"] and feats["source_file"] in crash_ctx["source_files"]:
                matched_source_files.add(feats["source_file"])

            # 2) same source component
            if feats["source_component"] and feats["source_component"] in crash_ctx["source_components"]:
                matched_components.add(feats["source_component"])

            # 3) same module
            if feats["module"] and feats["module"] in crash_ctx["modules"]:
                matched_modules.add(feats["module"])

            # 4) same class / namespace
            shared_classes = sym["classes"] & crash_ctx["classes"]
            if shared_classes:
                matched_classes.update(shared_classes)

            shared_namespaces = sym["namespaces"] & crash_ctx["namespaces"]
            if shared_namespaces:
                matched_namespaces.update(shared_namespaces)

            # 5) same method
            if method and method in crash_ctx["methods"]:
                matched_methods.add(method)

            # 6) shared flow tokens (threadpool/rpc/activate/socket/resource monitor...)
            shared_flow = feats["flow_tokens"] & crash_ctx["flow_tokens"]
            if shared_flow:
                matched_flow.update(shared_flow)

            # 7) shared sync tokens
            shared_sync = feats["sync_tokens"] & crash_ctx["sync_tokens"]
            if shared_sync:
                matched_sync.update(shared_sync)

        # Weighted scoring
        if matched_source_files:
            score += 120
            reasons.append(f"same_source_file={sorted(matched_source_files)[:3]}")

        if matched_components:
            score += 90
            reasons.append(f"same_component={sorted(matched_components)[:3]}")

        if matched_classes:
            score += 80
            reasons.append(f"same_class={sorted(matched_classes)[:3]}")

        if matched_namespaces:
            score += 20
            reasons.append(f"same_namespace={sorted(matched_namespaces)[:4]}")

        if matched_modules:
            score += 50
            reasons.append(f"same_module={sorted(matched_modules)[:3]}")

        if matched_methods:
            score += 35
            reasons.append(f"same_method={sorted(matched_methods)[:3]}")

        if matched_flow:
            score += 25
            reasons.append(f"shared_flow={sorted(matched_flow)[:4]}")

        if matched_sync:
            score += 20
            reasons.append(f"shared_sync={sorted(matched_sync)[:4]}")

        # 8) lifecycle inverse matching
        for crash_method in crash_ctx["methods"]:
            inverse_set = LIFECYCLE_INVERSES.get(crash_method, set())
            shared_inverse = inverse_set & thread_methods
            if shared_inverse:
                inv = sorted(shared_inverse)
                inverse_pairs.append((crash_method, inv))
                score += 110

        if inverse_pairs:
            reasons.append(
                "lifecycle_inverse="
                + ",".join([f"{a}->{'/'.join(b)}" for a, b in inverse_pairs[:3]])
            )

        # 9) If thread is idle but has strong direct relation, do NOT suppress it too hard
        if getattr(thread, "is_idle", False):
            if score >= 80:
                score -= 10   # lightly penalize only
                reasons.append("idle_but_related")
            else:
                score -= 100
                reasons.append("idle_unrelated")

        # 10) Penalize pure generic wait threads with no relation
        top_norm = [
            self.handler_normalize_function(f.function)
            for f in thread.frames[:4]
        ]
        if score == 0 and sum(1 for fn in top_norm if fn in GENERIC_WAIT_METHODS) >= 2:
            score -= 50
            reasons.append("generic_wait_noise")

        return score, reasons


    def handler_analyze_threads(self,
        content_type: str,
        stack_txt: str,
    ) -> Dict[str, Any]:

        logger.info("Analyzing threads from stack trace")

        if content_type == "registers":
            threads = self.handlerParseRegisterData(stack_txt)
        else:
            threads = self.handler_parse_dmp_data(stack_txt)

        if not threads:
            logger.info("No threads parsed")
            return {
                "error": "No threads parsed",
            }
        
        explicit_crash_tid = self.handler_extract_crashed_thread_id(stack_txt)

        if content_type == "registers":
            crashedList = [tid for tid, t in threads.items() if t.is_crashing]
            crash_tid = crashedList[0] if crashedList else explicit_crash_tid
            # Fallback to score-based detection when no (crashed) marker present.
            if crash_tid is None:
                crash_tid = self.handler_detect_crash_thread(threads)
        else:
            crash_tid = explicit_crash_tid or self.handler_detect_crash_thread(threads)
        
        if crash_tid and crash_tid in threads:
            threads[crash_tid].is_crashing = True


         # First pass: generic per-thread features
        for t in threads.values():
            self.handler_classify_thread_categories(t)
            self.handler_build_signature(t)
            self.handler_detect_idle_thread(t)
            self.handler_score_thread(t)
        
        # Build crash context
        crash_ctx = None
        if crash_tid and crash_tid in threads:
            crash_ctx = self.handler_build_crash_context(threads[crash_tid])

        # Second pass: relation-to-crash scoring
        for tid, t in threads.items():
            if tid == crash_tid:
                t.relation_score = 0
                t.relation_reasons = ["crash_thread"]
                continue
            if crash_ctx:
                rel_score, rel_reasons = self.handler_score_thread_against_crash(t, crash_ctx)
            else:
                rel_score, rel_reasons = (0, [])

            t.relation_score = rel_score
            t.relation_reasons = rel_reasons
            t.relevance_score += rel_score            

        representatives = self.handler_cluster_threads(threads)
        self.handler_correlate_threads(representatives)

        for t in representatives.values():
            self.handler_summarize_thread(t)

        ranked = sorted(
            representatives.values(),
            key=lambda x: (
                x.is_crashing,
                getattr(x, "relation_score", 0),
                x.relevance_score,
            ),
            reverse=True,
        )

        # Idle threads are pure synchronization-wait noise (no allocator/crash/destructor
        # activity). Always exclude them from the LLM input so the LLM cannot confuse a blocked worker-pool thread for a corruption source.
        idle_threads = [
            t for t in ranked 
            if t.is_idle and getattr(t, "relation_score", 0) < 80
        ]
        eligible = [
            t for t in ranked 
            if not (t.is_idle and getattr(t, "relation_score", 0) < 80)
        ]
        # Remove crash thread from "other threads" selection if desired
        eligible_non_crash = [t for t in eligible if not t.is_crashing]
        
        logger.info(
            "Eligible threads for LLM input (excluding only idle weakly-related threads): "
            "%d total, %d non-crash",
            len(eligible),
            len(eligible_non_crash),
        )

        top_threads = self.handler_select_diverse_threads(
            candidates=eligible_non_crash,
        )

        logger.info(
            "Selected %d diverse threads for LLM input: %s",
            len(top_threads),
            [
                {
                    "tid": t.tid,
                    "idle": t.is_idle,
                    "score": t.relevance_score,
                    "relation": getattr(t, "relation_score", 0),
                    "hint": self.handler_thread_diversity_hint(t),
                }
                for t in top_threads
            ],
        )

        llm_threads = []
        selected_raw_lines = []

        for t in top_threads:

            llm_threads.append({
                "thread_id": t.tid,
                "score": t.relevance_score,
                "base_score": getattr(t, "relevance_score", 0) - getattr(t, "relation_score", 0),
                "relation_score": getattr(t, "relation_score", 0),
                "relation_reasons": getattr(t, "relation_reasons", []),
                "categories": sorted(t.categories),
                "summary": t.summary,
                "signature": t.signature,
                "duplicate_threads": t.duplicate_threads,
            })

            for f in t.frames[:15]:
                selected_raw_lines.append(f.raw)

        suppressed = []
        for t in representatives.values():
            if t.duplicate_threads:
                suppressed.append({
                    "representative": t.tid,
                    "duplicates": t.duplicate_threads,
                    "signature": t.signature,
                })

        total_frames = sum(
            len(t.frames)
            for t in threads.values()
        )

        kept_frames = len(selected_raw_lines)

        saved_pct = int(
            100 * (1 - kept_frames / max(total_frames, 1))
        )

        return {
            "crash_thread": crash_tid,
            "top_threads": llm_threads,
            "excluded_idle_threads": [
                {
                    "thread_id": t.tid,
                    "score": t.relevance_score,
                    "categories": sorted(t.categories),
                    "signature": t.signature,
                }
                for t in idle_threads
            ],
            "suppressed_clusters": suppressed,
            "selected_frame_lines": selected_raw_lines,
            "token_reduction_estimate_pct": saved_pct,
            "stats": {
                "total_threads": len(threads),
                "representative_threads": len(representatives),
                "selected_threads": len(top_threads),
                "total_frames": total_frames,
                "kept_frames": kept_frames,
            },
        }
