ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF     := ploader.elf
SOURCES := src/main.cpp src/common.cpp src/config.cpp src/process.cpp \
           src/deps.cpp src/remote.cpp src/sandbox.cpp src/target.cpp \
           src/cusa.cpp src/ppsa.cpp src/service.cpp src/padhook.cpp \
           src/padhook_mem.cpp src/padhook_module.cpp src/padhook_stage.cpp \
           src/padhook_stub.cpp src/padhook_loader.cpp
CXXFLAGS += -std=c++17 -Wall -Wextra -O2 -g
LDFLAGS  +=

all: $(ELF)

$(ELF): $(SOURCES)
	$(CXX) $(CXXFLAGS) -o $@ $(SOURCES) $(LDFLAGS)

clean:
	rm -f $(ELF)
