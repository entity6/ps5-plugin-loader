ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF     := ploader.elf
SOURCES := main.cpp common.cpp config.cpp process.cpp deps.cpp remote.cpp \
           sandbox.cpp target.cpp cusa.cpp ppsa.cpp service.cpp \
           padhook.cpp padhook_mem.cpp padhook_module.cpp padhook_stage.cpp \
           padhook_stub.cpp padhook_loader.cpp
CXXFLAGS += -std=c++17 -Wall -Wextra -O2 -g
LDFLAGS  +=

all: $(ELF)

$(ELF): $(SOURCES)
	$(CXX) $(CXXFLAGS) -o $@ $(SOURCES) $(LDFLAGS)

clean:
	rm -f $(ELF)
