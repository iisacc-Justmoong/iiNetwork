cmake_minimum_required(VERSION 3.24)
project(iiNetwork VERSION 0.6.1 LANGUAGES CXX)
include(./cmake/ModuleImports.cmake)
option(BUILD_SHARED_LIBS "Build iiNetwork shared libraries" ON)
if(EMSCRIPTEN AND BUILD_SHARED_LIBS)
    set_property(GLOBAL PROPERTY TARGET_SUPPORTS_SHARED_LIBS TRUE)
endif()
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
set(_iinetwork_build_root "${CMAKE_CURRENT_SOURCE_DIR}/build")
cmake_path(IS_PREFIX _iinetwork_build_root "${CMAKE_BINARY_DIR}" NORMALIZE _iinetwork_in_build)
if(PROJECT_IS_TOP_LEVEL AND NOT _iinetwork_in_build)
    message(FATAL_ERROR "iiNetwork build artifacts must remain within its repository-local build/ directory")
endif()
include(CTest)
option(IINETWORK_BUILD_TESTS "Build iiNetwork contracts" ${PROJECT_IS_TOP_LEVEL})
option(IINETWORK_BUILD_EXAMPLES "Build iiNetwork example" OFF)
option(IINETWORK_BUILD_PYTHON "Build the Python streaming download API" OFF)
set(IINETWORK_PYBIND11_SOURCE_DIR "" CACHE PATH "Optional pybind11 source directory")
find_package(iiSDKCore 0.19 CONFIG REQUIRED GLOBAL COMPONENTS Runtime
    HINTS "$ENV{HOME}/.local/SDK/iiSDKCore")
find_package(iiJson 0.1.2 CONFIG REQUIRED GLOBAL HINTS "$ENV{HOME}/.local/SDK/iiJson")
find_package(CURL 7.62 REQUIRED GLOBAL)
find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto SSL GLOBAL)
if(APPLE)
    # The SDK's C headers are already supplied by -isysroot. Adding usr/include
    # ahead of libc++ breaks <cmath>/<cstring> with Xcode 27.
    include(cmake/AppleCurlIncludes.cmake)
    iinetwork_normalize_apple_curl(CURL::libcurl "${CMAKE_OSX_SYSROOT}")
endif()
set(_network_public_headers
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Application/Realtime.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Session/WebSocket.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Transport/Address.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Application/Application.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Transport/ByteStream.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Core/Error.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Presentation/Headers.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Presentation/Http.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Presentation/Download.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Core/Layers.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Transport/Local.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Core/Network.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Application/Peer.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Presentation/Presentation.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Application/Relay.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Security/Security.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Application/Server.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Session/Session.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Application/Stack.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Security/Tls.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Transport/Transport.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/Presentation/Wire.h"
)
foreach(_header IN LISTS _network_public_headers)
    get_filename_component(_name "${_header}" NAME)
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/include/iiNetwork/${_name}"
        CONTENT "#pragma once\n#include \"${_header}\"\n")
endforeach()
add_library(iiNetwork src/Core/Network.cpp src/Presentation/Wire.cpp src/Core/Layers.cpp src/Session/Session.cpp
    src/Presentation/Presentation.cpp src/Application/Application.cpp src/Application/Relay.cpp src/Application/Stack.cpp src/Application/Server.cpp
    src/Transport/Address.cpp src/Transport/ByteStream.cpp src/Transport/Transport.cpp src/Transport/Local.cpp src/Security/Security.cpp src/Security/Tls.cpp src/Presentation/Headers.cpp src/Application/Peer.cpp)
add_library(iiNetwork::iiNetwork ALIAS iiNetwork)
target_sources(iiNetwork PRIVATE src/Session/WebSocket.cpp)
target_sources(iiNetwork PRIVATE src/Transport/SocketReactor.cpp)
target_sources(iiNetwork PRIVATE src/Security/SystemTrust.cpp)
target_sources(iiNetwork PRIVATE src/Application/Realtime.cpp)
target_sources(iiNetwork PRIVATE src/Presentation/Download.cpp)
target_compile_features(iiNetwork PUBLIC cxx_std_23)
target_include_directories(iiNetwork PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE src/Core src/Transport src/Security src/Session src/Presentation src/Application)
target_link_libraries(iiNetwork PUBLIC iiSDKCore::Runtime iiJson::iiJson PRIVATE CURL::libcurl OpenSSL::SSL OpenSSL::Crypto)
set_target_properties(iiNetwork PROPERTIES AUTOMOC OFF AUTORCC OFF AUTOUIC OFF
    CXX_EXTENSIONS OFF POSITION_INDEPENDENT_CODE ON)
if(WIN32)
    target_compile_definitions(iiNetwork PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(iiNetwork PRIVATE ws2_32 iphlpapi crypt32)
elseif(APPLE)
    target_link_libraries(iiNetwork PRIVATE "-framework Security" "-framework CoreFoundation")
endif()
if(BUILD_SHARED_LIBS)
    set_target_properties(iiNetwork PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
    if(MINGW)
        # GNU PE auto-export otherwise leaks symbols from static dependencies
        # such as iiSDKCore into this DLL and causes duplicate definitions in
        # consumers that also link the original archive.
        target_link_options(iiNetwork PRIVATE "LINKER:--exclude-libs,ALL")
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "iOS")
        set_target_properties(iiNetwork PROPERTIES FRAMEWORK TRUE FRAMEWORK_VERSION A
            MACOSX_FRAMEWORK_IDENTIFIER "com.iisacc.iiNetwork")
    elseif(EMSCRIPTEN)
        target_compile_options(iiNetwork PRIVATE -fPIC)
        target_link_options(iiNetwork PRIVATE -sSIDE_MODULE=1)
    elseif(APPLE)
        set_property(TARGET iiNetwork APPEND PROPERTY INSTALL_RPATH "@loader_path")
    elseif(UNIX AND NOT EMSCRIPTEN)
        set_property(TARGET iiNetwork APPEND PROPERTY INSTALL_RPATH "$ORIGIN")
    endif()
endif()

if(IINETWORK_BUILD_PYTHON)
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter Development.Module)
    if(IINETWORK_PYBIND11_SOURCE_DIR)
        add_subdirectory("${IINETWORK_PYBIND11_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/pybind11" EXCLUDE_FROM_ALL)
    else()
        find_package(pybind11 3.0 CONFIG REQUIRED)
    endif()
    pybind11_add_module(iiNetworkPython MODULE src/Presentation/DownloadPython.cpp)
    target_link_libraries(iiNetworkPython PRIVATE iiNetwork::iiNetwork)
    # Preserve the configured SDK dependency directories for direct Python
    # imports; the relative path still supports bundled relocatable deployments.
    set_target_properties(iiNetworkPython PROPERTIES OUTPUT_NAME iiNetwork INSTALL_RPATH_USE_LINK_PATH TRUE)
    if(APPLE)
        set_target_properties(iiNetworkPython PROPERTIES INSTALL_RPATH "@loader_path/../..")
    elseif(UNIX)
        set_target_properties(iiNetworkPython PROPERTIES INSTALL_RPATH "$ORIGIN/../..")
    endif()
    install(TARGETS iiNetworkPython
        LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}/python/iiNetwork"
        RUNTIME DESTINATION "${CMAKE_INSTALL_LIBDIR}/python/iiNetwork")
    if(IINETWORK_BUILD_TESTS)
        add_test(NAME iiNetwork.download.python COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/download_python.py" "$<TARGET_FILE_DIR:iiNetworkPython>")
    endif()
endif()

if(IINETWORK_BUILD_TESTS)
    target_compile_definitions(iiNetwork PRIVATE IINETWORK_TESTING=1)
    add_executable(iiNetworkWireValues tests/wire_values.cpp)
    target_link_libraries(iiNetworkWireValues PRIVATE iiNetwork::iiNetwork)
    add_test(NAME iiNetwork.wire.values COMMAND iiNetworkWireValues)
    if(WIN32)
        add_library(iiNetworkWindowsHeaderMacros OBJECT tests/windows_header_macros.cpp)
        target_link_libraries(iiNetworkWindowsHeaderMacros PRIVATE iiNetwork::iiNetwork)
    endif()
    if(MINGW AND BUILD_SHARED_LIBS)
        add_test(NAME iiNetwork.WindowsExportBoundary COMMAND "${CMAKE_COMMAND}"
            "-DNM=${CMAKE_NM}" "-DIMPORT_LIBRARY=$<TARGET_LINKER_FILE:iiNetwork>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows_export_boundary.cmake")
    endif()
    add_test(NAME iiNetwork.JsonPackageContract COMMAND ${CMAKE_COMMAND}
        "-DSOURCE_ROOT=${CMAKE_CURRENT_SOURCE_DIR}" -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/json_package_contract.cmake")
    add_test(NAME iiNetwork.SourceLayout COMMAND ${CMAKE_COMMAND}
        "-DSOURCE_ROOT=${CMAKE_CURRENT_SOURCE_DIR}" -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/source_layout.cmake")
    add_executable(iiNetworkTransportAllocation tests/transport_allocation.cpp)
    target_link_libraries(iiNetworkTransportAllocation PRIVATE iiNetwork::iiNetwork)
    foreach(_case IN ITEMS shared view)
        add_test(NAME iiNetwork.transport.allocation_${_case} COMMAND iiNetworkTransportAllocation ${_case})
        set_tests_properties(iiNetwork.transport.allocation_${_case} PROPERTIES TIMEOUT 45)
    endforeach()
    add_test(NAME iiNetwork.AppleCurlIncludes COMMAND "${CMAKE_COMMAND}"
        "-DPROJECT_SOURCE=${CMAKE_CURRENT_SOURCE_DIR}" "-DPROJECT_BUILD=${CMAKE_CURRENT_BINARY_DIR}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/curl_alias_check.cmake")
    add_test(NAME iiNetwork.LoadBalancerBoundary COMMAND "${CMAKE_COMMAND}"
        -DROOT=${CMAKE_CURRENT_SOURCE_DIR} -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/load_balancer_boundary.cmake")
    add_executable(iiNetworkRealtimeTests tests/realtime.cpp)
    target_link_libraries(iiNetworkRealtimeTests PRIVATE iiNetwork::iiNetwork)
    foreach(_case rooms ordering bounds authentication lifecycle lifetime negotiation pacing feedback reentry protocol rtt)
        add_test(NAME iiNetwork.realtime.${_case} COMMAND iiNetworkRealtimeTests ${_case})
        set_tests_properties(iiNetwork.realtime.${_case} PROPERTIES TIMEOUT 30)
    endforeach()
    add_executable(iiNetworkSystemTrust tests/system_trust.cpp)
    target_link_libraries(iiNetworkSystemTrust PRIVATE iiNetwork::iiNetwork OpenSSL::SSL OpenSSL::Crypto)
    add_test(NAME iiNetwork.system_trust COMMAND iiNetworkSystemTrust)
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
    add_executable(iiNetworkRealtimeProcess tests/realtime_process.cpp)
    target_link_libraries(iiNetworkRealtimeProcess PRIVATE iiNetwork::iiNetwork)
    add_test(NAME iiNetwork.realtime.process COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/realtime_process.py" "$<TARGET_FILE:iiNetworkRealtimeProcess>")
    set_tests_properties(iiNetwork.realtime.process PROPERTIES TIMEOUT 60)
    add_executable(iiNetworkHttpExchange tests/http_exchange.cpp)
    target_link_libraries(iiNetworkHttpExchange PRIVATE iiNetwork::iiNetwork)
    add_test(NAME iiNetwork.http.exchange COMMAND iiNetworkHttpExchange)
    add_executable(iiNetworkHttpShutdown tests/http_shutdown.cpp)
    target_link_libraries(iiNetworkHttpShutdown PRIVATE iiNetwork::iiNetwork)
    foreach(_case graceful deadline response)
        add_test(NAME iiNetwork.http.shutdown.${_case} COMMAND iiNetworkHttpShutdown ${_case})
        set_tests_properties(iiNetwork.http.shutdown.${_case} PROPERTIES TIMEOUT 15)
    endforeach()
    add_executable(iiNetworkWebSocket tests/websocket.cpp)
    target_link_libraries(iiNetworkWebSocket PRIVATE iiNetwork::iiNetwork)
    foreach(_case handshake frames limits tcp)
        add_test(NAME iiNetwork.websocket.${_case} COMMAND iiNetworkWebSocket ${_case})
        set_tests_properties(iiNetwork.websocket.${_case} PROPERTIES TIMEOUT 20)
    endforeach()
    add_executable(iiNetworkContracts tests/contracts.cpp)
    target_link_libraries(iiNetworkContracts PRIVATE iiNetwork::iiNetwork)
    set_target_properties(iiNetworkContracts PROPERTIES AUTOMOC OFF AUTORCC OFF AUTOUIC OFF)
    foreach(_case layers session presentation application native stack relay server)
        add_test(NAME iiNetwork.${_case} COMMAND iiNetworkContracts ${_case})
        set_tests_properties(iiNetwork.${_case} PROPERTIES TIMEOUT 30)
    endforeach()
    get_filename_component(_iinetwork_openssl_prefix "${OPENSSL_INCLUDE_DIR}" DIRECTORY)
    find_program(IINETWORK_OPENSSL_COMMAND NAMES openssl HINTS
        "${_iinetwork_openssl_prefix}/bin" "${_iinetwork_openssl_prefix}/tools/openssl" REQUIRED)
    add_executable(iiNetworkInterfaces tests/interfaces.cpp)
    target_link_libraries(iiNetworkInterfaces PRIVATE iiNetwork::iiNetwork)
    if(WIN32)
        # The address fixture calls IP Helper directly to verify the SDK's
        # interpretation of loopback scope names against Windows.
        target_link_libraries(iiNetworkInterfaces PRIVATE iphlpapi)
    endif()
    set_target_properties(iiNetworkInterfaces PROPERTIES AUTOMOC OFF AUTORCC OFF AUTOUIC OFF)
    string(RANDOM LENGTH 16 ALPHABET 0123456789abcdef _network_fixture_nonce)
    set(_network_state "${CMAKE_CURRENT_SOURCE_DIR}/resources/.state")
    set(_network_fixture "${_network_state}/tls-${_network_fixture_nonce}")
    add_test(NAME iiNetwork.FixtureLayout COMMAND "${CMAKE_COMMAND}"
        "-DRESOURCE_ROOT=${_network_state}" "-DFIXTURE=${_network_fixture}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixture_layout.cmake")
    add_test(NAME iiNetwork.TlsCleanup COMMAND "${CMAKE_COMMAND}"
        "-DRESOURCE_ROOT=${_network_state}" "-DFIXTURE=${_network_fixture}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixture_cleanup.cmake")
    set_tests_properties(iiNetwork.TlsCleanup PROPERTIES FIXTURES_CLEANUP iiNetworkTls)
    add_test(NAME iiNetwork.TlsFixtures COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/create_tls_fixtures.py" "${IINETWORK_OPENSSL_COMMAND}"
        "${_network_fixture}")
    set_tests_properties(iiNetwork.TlsFixtures PROPERTIES FIXTURES_SETUP iiNetworkTls TIMEOUT 60)
    foreach(_case address tcp udp local tls http servers)
        add_test(NAME iiNetwork.interfaces.${_case} COMMAND iiNetworkInterfaces ${_case} "${_network_fixture}")
        set_tests_properties(iiNetwork.interfaces.${_case} PROPERTIES TIMEOUT 30 FIXTURES_REQUIRED iiNetworkTls)
    endforeach()
    add_executable(iiNetworkPeers tests/peers.cpp)
    target_link_libraries(iiNetworkPeers PRIVATE iiNetwork::iiNetwork)
    add_executable(iiNetworkPeerEvents tests/peer_events.cpp)
    target_link_libraries(iiNetworkPeerEvents PRIVATE iiNetwork::iiNetwork)
    add_test(NAME iiNetwork.peers.events COMMAND iiNetworkPeerEvents)
    set_tests_properties(iiNetwork.peers.events PROPERTIES TIMEOUT 30)
    add_executable(iiNetworkSocketReactorTests tests/socket_reactor.cpp)
    target_link_libraries(iiNetworkSocketReactorTests PRIVATE iiNetwork::iiNetwork)
    target_include_directories(iiNetworkSocketReactorTests PRIVATE src/Core src/Transport)
    add_test(NAME iiNetwork.socket_reactor COMMAND iiNetworkSocketReactorTests)
    set_tests_properties(iiNetwork.socket_reactor PROPERTIES TIMEOUT 30)
    add_executable(iiNetworkSocketReactorFailureTests tests/socket_reactor_failure.cpp)
    target_link_libraries(iiNetworkSocketReactorFailureTests PRIVATE iiNetwork::iiNetwork)
    target_compile_definitions(iiNetworkSocketReactorFailureTests PRIVATE IINETWORK_TESTING=1)
    target_include_directories(iiNetworkSocketReactorFailureTests PRIVATE src/Core src/Transport)
    add_test(NAME iiNetwork.socket_reactor.failure COMMAND iiNetworkSocketReactorFailureTests "${_network_fixture}")
    set_tests_properties(iiNetwork.socket_reactor.failure PROPERTIES TIMEOUT 30 FIXTURES_REQUIRED iiNetworkTls)
    add_executable(iiNetworkHttpEvents tests/http_events.cpp)
    target_link_libraries(iiNetworkHttpEvents PRIVATE iiNetwork::iiNetwork)
    add_test(NAME iiNetwork.http.events COMMAND iiNetworkHttpEvents)
    add_test(NAME iiNetwork.http.isolation COMMAND iiNetworkHttpEvents isolation)
    set_tests_properties(iiNetwork.http.events iiNetwork.http.isolation PROPERTIES TIMEOUT 30)
    add_executable(iiNetworkDownloadTests tests/download.cpp)
    target_link_libraries(iiNetworkDownloadTests PRIVATE iiNetwork::iiNetwork OpenSSL::Crypto)
    add_test(NAME iiNetwork.download COMMAND iiNetworkDownloadTests)
    set_tests_properties(iiNetwork.download PROPERTIES TIMEOUT 30)
    add_executable(iiNetworkDownloadIntegration tests/download_integration.cpp)
    target_link_libraries(iiNetworkDownloadIntegration PRIVATE iiNetwork::iiNetwork OpenSSL::Crypto)
    add_test(NAME iiNetwork.download.integration COMMAND iiNetworkDownloadIntegration)
    set_tests_properties(iiNetwork.download.integration PROPERTIES TIMEOUT 30)
    foreach(_case duplex lifecycle policy protocol transports)
        add_test(NAME iiNetwork.peers.${_case} COMMAND iiNetworkPeers ${_case} "${_network_fixture}")
        set_tests_properties(iiNetwork.peers.${_case} PROPERTIES TIMEOUT 30)
    endforeach()
    set_tests_properties(iiNetwork.peers.transports PROPERTIES FIXTURES_REQUIRED iiNetworkTls)
    set(_header_checks)
    foreach(_header Error Network Address ByteStream Transport Local Security Tls Headers Http Download Wire Layers Session Presentation Application Relay Server Stack Peer WebSocket Realtime)
        set(_check "${CMAKE_CURRENT_BINARY_DIR}/header-checks/${_header}.cpp")
        configure_file(cmake/header.cpp.in "${_check}" @ONLY)
        list(APPEND _header_checks "${_check}")
    endforeach()
    add_library(iiNetworkPublicHeaders OBJECT ${_header_checks})
    target_link_libraries(iiNetworkPublicHeaders PRIVATE iiNetwork::iiNetwork)
    add_test(NAME iiNetwork.Boundary COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/boundary.py" "${CMAKE_CURRENT_SOURCE_DIR}")
endif()
if(IINETWORK_BUILD_EXAMPLES)
    add_executable(iiNetworkExample examples/roundtrip.cpp)
    target_link_libraries(iiNetworkExample PRIVATE iiNetwork::iiNetwork)
    set_target_properties(iiNetworkExample PROPERTIES AUTOMOC OFF AUTORCC OFF AUTOUIC OFF)
    add_executable(iiNetworkPeerExample examples/peers.cpp)
    target_link_libraries(iiNetworkPeerExample PRIVATE iiNetwork::iiNetwork)
    set_target_properties(iiNetworkPeerExample PROPERTIES AUTOMOC OFF AUTORCC OFF AUTOUIC OFF)
    add_executable(iiNetworkRealtimeExample example/realtime.cpp)
    target_link_libraries(iiNetworkRealtimeExample PRIVATE iiNetwork::iiNetwork)
    set_target_properties(iiNetworkRealtimeExample PROPERTIES AUTOMOC OFF AUTORCC OFF AUTOUIC OFF)
    if(IINETWORK_BUILD_TESTS)
        add_test(NAME iiNetwork.Example COMMAND iiNetworkExample)
        add_test(NAME iiNetwork.PeerExample COMMAND iiNetworkPeerExample)
        add_test(NAME iiNetwork.RealtimeExample COMMAND iiNetworkRealtimeExample)
        set_tests_properties(iiNetwork.RealtimeExample PROPERTIES TIMEOUT 30)
        set_tests_properties(iiNetwork.PeerExample PROPERTIES TIMEOUT 10)
    endif()
endif()
install(TARGETS iiNetwork EXPORT iiNetworkTargets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    FRAMEWORK DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(FILES cmake/AppleCurlIncludes.cmake DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iiNetwork)
install(FILES ${_network_public_headers}
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/iiNetwork)
export(EXPORT iiNetworkTargets NAMESPACE iiNetwork::)
configure_file(cmake/AppleCurlIncludes.cmake AppleCurlIncludes.cmake COPYONLY)
install(EXPORT iiNetworkTargets NAMESPACE iiNetwork:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iiNetwork)
configure_package_config_file(cmake/iiNetworkConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/iiNetworkConfig.cmake" INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iiNetwork)
write_basic_package_version_file("${CMAKE_CURRENT_BINARY_DIR}/iiNetworkConfigVersion.cmake"
    VERSION ${PROJECT_VERSION} COMPATIBILITY SameMajorVersion)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/iiNetworkConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/iiNetworkConfigVersion.cmake" DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iiNetwork)
install(FILES README.md LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/iiNetwork)
install(DIRECTORY docs/ DESTINATION ${CMAKE_INSTALL_DATADIR}/iiNetwork/docs)
install(DIRECTORY example/ComputeMigration DESTINATION ${CMAKE_INSTALL_DATADIR}/iiNetwork/example
    PATTERN build EXCLUDE PATTERN "__pycache__" EXCLUDE)

if(IINETWORK_BUILD_TESTS AND BUILD_SHARED_LIBS AND NOT CMAKE_CROSSCOMPILING)
    add_test(NAME iiNetwork.shared_link COMMAND "${CMAKE_COMMAND}"
        "-DIMAGE=$<TARGET_FILE:iiNetworkTransportAllocation>" "-DEXPECTED=$<TARGET_FILE:iiNetwork>"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/shared_link.cmake")
endif()
