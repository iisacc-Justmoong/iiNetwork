# Inspect the cross-built import library without starting Windows code.
# The DLL must export its own public API, not definitions pulled from a
# statically linked iiSDKCore archive, which collide in downstream consumers.
if(NOT NM OR NOT IMPORT_LIBRARY OR NOT EXISTS "${IMPORT_LIBRARY}")
    message(FATAL_ERROR "A cross nm tool and iiNetwork import library are required")
endif()
execute_process(COMMAND "${NM}" -g -C "${IMPORT_LIBRARY}"
    RESULT_VARIABLE status OUTPUT_VARIABLE symbols ERROR_VARIABLE error)
if(NOT status EQUAL 0)
    message(FATAL_ERROR "Cannot inspect iiNetwork exports: ${error}")
endif()
if(NOT symbols MATCHES "ii::network::Udp::bind")
    message(FATAL_ERROR "The iiNetwork public API is missing from the import library")
endif()
if(symbols MATCHES "ii::io::Channel::")
    message(FATAL_ERROR "The iiNetwork import library re-exports static iiSDKCore Channel definitions")
endif()
