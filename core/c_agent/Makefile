# core/c_agent/Makefile
#
# Hosted C agent library, Windows PICO, unit tests and fuzz targets. The agent
# is assembled from pluggable providers, one per external dependency,
# mirroring core/modules/stager_linux's TRANSPORT=<name> model. Select them on
# the command line, e.g.:
#
#   make agent CRYPTO=mbedtls GZIP=miniz TRANSPORT=libcurl
#
# Configuration lives in mk/config.mk, hosted and Windows targets in
# mk/build.mk, PICO targets in mk/pico.mk, and Linux host-only tests, fuzzing
# and the Windows guest e2e in mk/tests.mk, mk/fuzz.mk and mk/e2e-windows.mk.

include mk/config.mk
include mk/build.mk
include mk/pico.mk

ifeq ($(PLATFORM),linux)
include mk/tests.mk
include mk/fuzz.mk
include mk/e2e-windows.mk
else
test fuzz:
	$(error PLATFORM=windows has no host test target; cross-build with `make agent PLATFORM=windows`)
endif
