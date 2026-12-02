# Exercise the command parser against scratch memory in the bundled DOS fixture.
string(REPEAT " ff" 31 too_many_bytes)
string(REPEAT " " 1024 padding)
string(CONCAT commands
    "wm 0x8300 12 0x34;"
    "wm 0x8300 aa gg;"
    "wm 0x8300 aa 100;"
    "wm 0x8300${too_many_bytes};"
    "wm 0x8300 cd${padding} xx;"
    "x 0x8300 2;"
    "b 0x8300;"
    "dis 4294967297;"
    "d 4294967297;"
    "wp 0x8301 4294967297;"
    "bl;q")
string(REPLACE ";" "\n" lines "${commands}")
set(input "${CMAKE_CURRENT_BINARY_DIR}/xxdebug_cli_input.txt")
file(WRITE "${input}" "${lines}\n")

foreach(mode IN ITEMS batch interactive)
    if(mode STREQUAL "batch")
        execute_process(COMMAND "${CLI}" --emul -x "${commands}" "${FIXTURE}"
            RESULT_VARIABLE status OUTPUT_VARIABLE output ERROR_VARIABLE error)
    else()
        execute_process(COMMAND "${CLI}" --emul "${FIXTURE}" INPUT_FILE "${input}"
            RESULT_VARIABLE status OUTPUT_VARIABLE output ERROR_VARIABLE error)
    endif()
    if(NOT status STREQUAL "0")
        message(FATAL_ERROR "${mode} failed (${status}): ${error}")
    endif()
    foreach(expected IN ITEMS "invalid byte: gg" "invalid byte: 100"
            "too many command arguments" "command line too long"
            "0000000000008300  12 34" "invalid breakpoint ID"
            "invalid watchpoint length" "#1 sw")
        string(FIND "${output}" "${expected}" pos)
        if(pos EQUAL -1)
            message(FATAL_ERROR "${mode}: missing '${expected}' in\n${output}")
        endif()
    endforeach()
    if(output MATCHES "\\(disabled\\)|watchpoint #[0-9]+")
        message(FATAL_ERROR "${mode}: an invalid command changed a breakpoint\n${output}")
    endif()
endforeach()
file(REMOVE "${input}")

foreach(pid IN ITEMS "0" "0oops" "-1" "18446744073709551616")
    execute_process(COMMAND "${CLI}" --emul -x q --attach "${pid}" "${FIXTURE}"
        RESULT_VARIABLE status OUTPUT_VARIABLE output ERROR_VARIABLE error)
    if(NOT status STREQUAL "2" OR NOT error MATCHES "invalid process ID")
        message(FATAL_ERROR "invalid --attach ${pid} returned ${status}: ${error}${output}")
    endif()
endforeach()
