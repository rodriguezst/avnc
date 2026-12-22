# Apply patches to build-local copies. Keep the
# pinned submodule pristine even when Gradle configures multiple ABIs at once.
find_package(Git REQUIRED)
find_package(OpenSSL REQUIRED)
set(apple_dir "${CMAKE_CURRENT_LIST_DIR}")
set(overlay "${CMAKE_CURRENT_BINARY_DIR}/apple-client")
get_filename_component(client_dir "${AVNC_LIBVNC_SRC_DIR}/src/libvncclient" ABSOLUTE)
file(MAKE_DIRECTORY "${overlay}")
# rfbclient.c includes this decoder directly for each pixel format.
configure_file("${client_dir}/zrle.c" "${overlay}/zrle.c" COPYONLY)
get_target_property(client_sources vncclient SOURCES)
get_filename_component(common_dir "${client_dir}/../common" ABSOLUTE)
foreach(source "${client_dir}/rfbclient.c" "${client_dir}/sockets.c"
               "${client_dir}/vncviewer.c" "${client_dir}/tls_openssl.c" "${common_dir}/crypto_openssl.c")
    if(NOT source IN_LIST client_sources)
        message(FATAL_ERROR "Unexpected LibVNCClient source list, missing ${source}")
    endif()
    get_filename_component(file "${source}" NAME)
    configure_file("${source}" "${overlay}/${file}" COPYONLY)
    list(REMOVE_ITEM client_sources "${source}")
    list(APPEND client_sources "${overlay}/${file}")
endforeach()
# Keep sanitizer fixes for ZRLE and OpenSSL ownership separate from the
# protocol hooks so they can be dropped independently on a submodule update.
set(patches "${apple_dir}/libvncclient-fixes.patch" "${apple_dir}/libvncclient.patch")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${patches})
execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env "GIT_CEILING_DIRECTORIES=${CMAKE_CURRENT_BINARY_DIR}"
            "${GIT_EXECUTABLE}" apply --no-index ${patches}
    WORKING_DIRECTORY "${overlay}" RESULT_VARIABLE patch_result)
if(NOT patch_result EQUAL 0)
    message(FATAL_ERROR "Cannot apply AVNC Apple hooks to pinned LibVNCClient")
endif()
set_property(TARGET vncclient PROPERTY SOURCES "${client_sources}")
target_compile_features(vncclient PRIVATE c_std_11)
target_include_directories(vncclient BEFORE PRIVATE "${client_dir}")
target_include_directories(vncclient PRIVATE "${apple_dir}" "${OPENSSL_INCLUDE_DIR}")
target_sources(vncclient PRIVATE
    "${apple_dir}/auth.c"
    "${apple_dir}/srp.c"
    "${apple_dir}/session.c"
    "${apple_dir}/display.c")
target_link_libraries(vncclient OpenSSL::Crypto)
