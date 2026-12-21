# Runs `clangd --check` on one translation unit and fails the build when it reports a diagnostic.
#
# Invoked at build time by the per-translation-unit custom commands registered from
# `jspronet_enable_clangd`. Expected variables:
#   JSPRONET_CLANGD   path to the clangd executable
#   JSPRONET_SOURCE   absolute path to the source file to check
#   JSPRONET_CDB_DIR  build directory holding `compile_commands.json`
#   JSPRONET_STAMP    file touched only when the check is clean
#
# clangd exits non-zero for its code-action tweak probes even when the file is clean, so the exit
# code is not used as the verdict; only diagnostic lines (`E[...]`/`W[...]`) count. Lines about
# `tweak:` are internal code-action probes, not diagnostics.

foreach(_var IN ITEMS JSPRONET_CLANGD JSPRONET_SOURCE JSPRONET_CDB_DIR JSPRONET_STAMP)
    if(NOT DEFINED ${_var})
        message(FATAL_ERROR "ClangdCheck.cmake: ${_var} is not set")
    endif()
endforeach()

get_filename_component(_stamp_dir "${JSPRONET_STAMP}" DIRECTORY)
file(MAKE_DIRECTORY "${_stamp_dir}")

execute_process(
    COMMAND "${JSPRONET_CLANGD}" "--check=${JSPRONET_SOURCE}"
            "--compile-commands-dir=${JSPRONET_CDB_DIR}"
    WORKING_DIRECTORY "${JSPRONET_CDB_DIR}"
    RESULT_VARIABLE _status
    OUTPUT_VARIABLE _stdout
    ERROR_VARIABLE _stderr)

set(_output "${_stdout}\n${_stderr}")
string(REPLACE "\r\n" "\n" _output "${_output}")
string(REPLACE ";" "\\;" _output "${_output}")
string(REPLACE "\n" ";" _lines "${_output}")

set(_diagnostics "")
foreach(_line IN LISTS _lines)
    string(STRIP "${_line}" _line)
    if(_line MATCHES "^[EW]\\[[^]]*\\] ")
        if(NOT _line MATCHES "tweak:")
            string(APPEND _diagnostics "  ${_line}\n")
        endif()
    endif()
endforeach()

if(NOT _diagnostics STREQUAL "")
    file(REMOVE "${JSPRONET_STAMP}")
    message(FATAL_ERROR "clangd reported diagnostics for ${JSPRONET_SOURCE}:\n${_diagnostics}")
endif()

if(NOT _output MATCHES "All checks completed")
    file(REMOVE "${JSPRONET_STAMP}")
    message(FATAL_ERROR
        "clangd --check did not complete for ${JSPRONET_SOURCE} (exit ${_status}):\n${_output}")
endif()

file(WRITE "${JSPRONET_STAMP}" "clean\n")
