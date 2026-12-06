PORT ?= /dev/ttyUSB0
FQBN ?= esp32:esp32:esp32:PartitionScheme=no_ota,CPUFreq=240,FlashMode=qio,FlashFreq=80,UploadSpeed=460800
# velocidade acima de tamanho
EXTRA ?=
# SDK recompilado (tools/sdk/build_sdk.sh): buffers TLS dinâmicos, mais sockets. SDK= vazio usa o original.
SDK ?= $(HOME)/esp/pbx32-sdk/esp32
BUILD_FLAGS = --build-property "compiler.optimization_flags=-O2" --build-property "compiler.cpp.extra_flags=$(EXTRA)" \
              $(if $(SDK),--build-property "tools.esp32-arduino-libs.path=$(SDK)")
SRC = $(filter-out src/ipreasm.cpp src/tls_esp.cpp,$(wildcard src/*.cpp))

.PHONY: host test prompts firmware flash fs monitor
.DEFAULT_GOAL := host
host: build/pbx_host

src/web_page.h: web/index.html tools/web_page.py
	python3 tools/web_page.py
build/pbx_host: $(SRC) $(wildcard src/*.h) src/web_page.h host/main.cpp host/tls_host.cpp
	@mkdir -p build
	g++ -std=c++17 -g -Wall -Wextra -Wno-unused-parameter -D_GLIBCXX_DEBUG -o $@ $(SRC) host/main.cpp host/tls_host.cpp -lssl -lcrypto

test: host
	python3 test/run.py

prompts:
	python3 tools/prompts.py

firmware: src/web_page.h
	arduino-cli compile -b $(FQBN) $(BUILD_FLAGS) --build-path build/fw .

flash: firmware
	arduino-cli upload -b $(FQBN) -p $(PORT) --input-dir build/fw .

fs:
	python3 tools/mkfs.py $(PORT)

monitor:
	arduino-cli monitor -p $(PORT) -c baudrate=115200
