# Copy-free reference to the portable library in ../../../relay_core (no symlinks, no duplicated sources).
set(RC ${CMAKE_CURRENT_LIST_DIR}/../../../relay_core)
idf_component_register(
  SRCS ${RC}/src/relay_cbor.c ${RC}/src/relay_object.c ${RC}/src/relay_prosp.c ${RC}/src/relay_caps.c ${RC}/src/relay_fabric.c
       ${RC}/src/relay_store.c ${RC}/src/relay_node.c ${RC}/src/relay_session.c ${RC}/src/relay_errors.c ${RC}/src/relay_ble.c
       ${RC}/crypto/relay_crypto_mbedtls.c
  INCLUDE_DIRS ${RC}/include
  REQUIRES mbedtls esp_hw_support)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-unused-parameter)
