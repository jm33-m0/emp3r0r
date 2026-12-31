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
# mk/build.mk, PICO targets in mk/pico.mk, Linux host-only tests and fuzzing
# in mk/tests.mk and mk/fuzz.mk, and native Windows BOF smoke e2e in
# mk/win-bof-e2e.mk.

include mk/config.mk
include mk/build.mk
include mk/pico.mk
include mk/win-bof-e2e.mk

ifeq ($(PLATFORM),linux)
include mk/tests.mk
include mk/fuzz.mk
else
test fuzz:
	$(error PLATFORM=windows has no host test target; cross-build with `make agent PLATFORM=windows` or run `make win-bof-e2e` on Windows)
endif
