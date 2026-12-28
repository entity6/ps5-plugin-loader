#include "padhook_internal.hpp"

namespace padhook
{
    namespace detail
    {

        bool read_file_all(const std::string& path, std::vector<uint8_t>& out)
        {
            int fd = open(path.c_str(), O_RDONLY);
            if (fd < 0)
            {
                logf(padhook::kError, "manual: cannot open %s (errno %d)", path.c_str(), errno);
                return false;
            }

            struct stat info;
            if (fstat(fd, &info) != 0 || info.st_size <= 0)
            {
                logf(padhook::kError, "manual: cannot stat %s (errno %d)", path.c_str(), errno);
                close(fd);
                return false;
            }

            out.resize((size_t)info.st_size);
            size_t done = 0;
            while (done < out.size())
            {
                ssize_t got = read(fd, out.data() + done, out.size() - done);
                if (got <= 0)
                {
                    logf(padhook::kError, "manual: short read on %s (%zu/%zu)", path.c_str(), done, out.size());
                    close(fd);
                    return false;
                }
                done += (size_t)got;
            }
            close(fd);
            return true;
        }

        bool prx_va_to_file(const ManualPrx& prx, uint64_t va, uint64_t& offset)
        {
            for (const Elf64_Phdr& phdr : prx.phdrs)
            {
                if (phdr.p_type != PT_LOAD || va < phdr.p_vaddr)
                    continue;
                if (va - phdr.p_vaddr >= phdr.p_filesz)
                    continue;
                offset = phdr.p_offset + (va - phdr.p_vaddr);
                return true;
            }
            return false;
        }

        bool read_dynamic_tags(const ManualPrx& prx, std::vector<Elf64_Dyn>& out)
        {
            uint64_t offset = 0;
            out.clear();

            if (!prx.dynamic_va || !prx.dynamic_size || !prx_va_to_file(prx, prx.dynamic_va, offset))
                return false;

            for (size_t done = 0; done + sizeof(Elf64_Dyn) <= prx.dynamic_size; done += sizeof(Elf64_Dyn))
            {
                Elf64_Dyn item;

                if (offset + done + sizeof(item) > prx.file.size())
                    return false;
                memcpy(&item, prx.file.data() + offset + done, sizeof(item));
                if (item.d_tag == DT_NULL)
                    break;
                out.push_back(item);
            }
            return !out.empty();
        }

        bool parse_prx(const std::string& path, ManualPrx& prx)
        {
            Elf64_Ehdr header;

            if (!read_file_all(path, prx.file))
                return false;
            if (prx.file.size() < sizeof(header))
            {
                logf(padhook::kError, "manual: %s is shorter than an ELF header", path.c_str());
                return false;
            }

            memcpy(&header, prx.file.data(), sizeof(header));
            if (memcmp(header.e_ident, ELFMAG, SELFMAG) != 0 || header.e_ident[EI_CLASS] != ELFCLASS64 || header.e_ident[EI_DATA] != ELFDATA2LSB)
            {
                logf(padhook::kError,
                     "manual: %s is not a 64-bit little-endian ELF "
                     "(it has to be the PRX, not the SELF)",
                     path.c_str());
                return false;
            }
            if (header.e_type != ET_DYN && header.e_type != 0xfe18)
            {
                logf(padhook::kError,
                     "manual: %s has e_type %#x; a PRX is ET_DYN (3) "
                     "or 0xfe18",
                     path.c_str(), (unsigned)header.e_type);
                return false;
            }
            if (!header.e_phnum || header.e_phentsize != sizeof(Elf64_Phdr) || (uint64_t)header.e_phoff + (uint64_t)header.e_phnum * sizeof(Elf64_Phdr) > prx.file.size())
            {
                logf(padhook::kError, "manual: %s has an unusable program header table", path.c_str());
                return false;
            }

            prx.phdrs.resize(header.e_phnum);
            memcpy(prx.phdrs.data(), prx.file.data() + header.e_phoff, prx.phdrs.size() * sizeof(Elf64_Phdr));

            uint64_t end = 0;
            for (const Elf64_Phdr& phdr : prx.phdrs)
            {
                if (phdr.p_type == PT_LOAD)
                {
                    if (phdr.p_offset + phdr.p_filesz > prx.file.size())
                    {
                        logf(padhook::kError,
                             "manual: %s has a segment past the end "
                             "of the file",
                             path.c_str());
                        return false;
                    }
                    if (phdr.p_vaddr + phdr.p_memsz > end)
                        end = phdr.p_vaddr + phdr.p_memsz;
                }
                else if (phdr.p_type == PT_DYNAMIC)
                {
                    prx.dynamic_va = phdr.p_vaddr;
                    prx.dynamic_size = (size_t)phdr.p_filesz;
                }
            }

            std::vector<Elf64_Dyn> dynamic;
            if (!read_dynamic_tags(prx, dynamic))
            {
                logf(padhook::kError, "manual: %s has no dynamic section", path.c_str());
                return false;
            }
            for (const Elf64_Dyn& item : dynamic)
                if (item.d_tag == DT_INIT && item.d_un.d_ptr)
                    prx.init = item.d_un.d_ptr;

            if (!prx.init)
                prx.init = header.e_entry;
            if (!prx.init)
            {
                logf(padhook::kError, "manual: %s has neither DT_INIT nor an entry point", path.c_str());
                return false;
            }

            prx.map_size = (size_t)align_up(end, kPageSize);
            if (!prx.map_size)
            {
                logf(padhook::kError, "manual: %s maps to nothing", path.c_str());
                return false;
            }

            logf(padhook::kInfo, "manual: %s: %zu segment(s), %zu bytes of image, entry +%#llx", path.c_str(), prx.phdrs.size(), prx.map_size, (unsigned long long)prx.init);
            return true;
        }

        bool open_prx(const std::string& path, ManualPrx& prx)
        {
            return parse_prx(path, prx);
        }

        struct ResolvedSymbol
        {
            char nid[12];
            uintptr_t address;
        };

        constexpr char kModuleStartNid[] = "BaOKcng8g88";

        struct Resolver
        {
            pid_t pid = -1;
            std::vector<uint32_t> handles;
            std::vector<ResolvedSymbol> cache;

            void add(uint32_t handle)
            {
                if (!handle)
                    return;
                for (uint32_t known : handles)
                    if (known == handle)
                        return;
                handles.push_back(handle);
            }

            uintptr_t find(const char* nid)
            {
                for (const ResolvedSymbol& entry : cache)
                    if (memcmp(entry.nid, nid, 11) == 0)
                        return entry.address;

                ResolvedSymbol entry = {};
                memcpy(entry.nid, nid, 11);
                for (uint32_t handle : handles)
                {
                    entry.address = (uintptr_t)kernel_dynlib_resolve(pid, handle, nid);
                    if (entry.address)
                        break;
                }
                cache.push_back(entry);
                return entry.address;
            }
        };

        bool build_image(pid_t pid, const ManualPrx& prx, uint64_t base, std::vector<uint8_t>& image, uint64_t& entry, uint64_t& start_address)
        {
            std::vector<Elf64_Dyn> dynamic;
            if (!read_dynamic_tags(prx, dynamic))
            {
                logf(padhook::kError, "manual: the PRX has no dynamic section");
                return false;
            }

            image.assign(prx.map_size, 0);
            uint64_t image_end = 0;

            for (const Elf64_Phdr& phdr : prx.phdrs)
            {
                if (phdr.p_type != PT_LOAD)
                    continue;
                if (phdr.p_vaddr + phdr.p_memsz > image_end)
                    image_end = phdr.p_vaddr + phdr.p_memsz;
                if (!phdr.p_filesz)
                    continue;
                memcpy(image.data() + phdr.p_vaddr, prx.file.data() + phdr.p_offset, (size_t)phdr.p_filesz);
            }

            uint64_t stub_cursor = align_up(image_end, 16);
            size_t stubs = 0;

            auto returning_stub = [&]() -> uintptr_t {
                static const uint8_t code[16] = {0x31, 0xc0, 0xc3};

                if (stub_cursor + sizeof(code) > image.size())
                {
                    logf(padhook::kError,
                         "manual: no room left in the image for a "
                         "returning stub (used %zu, image %zu bytes)",
                         stubs, image.size());
                    return 0;
                }
                memcpy(image.data() + stub_cursor, code, sizeof(code));
                uintptr_t address = base + stub_cursor;
                stub_cursor += sizeof(code);
                stubs++;
                return address;
            };

            uint64_t symtab_va = 0;
            uint64_t strtab_va = 0;
            uint64_t rela_va = 0;
            uint64_t jmprel_va = 0;
            uint64_t hash_va = 0;
            size_t strsz = 0;
            size_t relasz = 0;
            size_t pltrelsz = 0;
            size_t relaent = sizeof(Elf64_Rela);
            std::vector<uint64_t> needed;

            for (const Elf64_Dyn& item : dynamic)
            {
                switch (item.d_tag)
                {
                    case DT_SYMTAB:
                        symtab_va = item.d_un.d_ptr;
                        break;
                    case DT_STRTAB:
                        strtab_va = item.d_un.d_ptr;
                        break;
                    case DT_STRSZ:
                        strsz = (size_t)item.d_un.d_val;
                        break;
                    case DT_RELA:
                        rela_va = item.d_un.d_ptr;
                        break;
                    case DT_RELASZ:
                        relasz = (size_t)item.d_un.d_val;
                        break;
                    case DT_RELAENT:
                        relaent = (size_t)item.d_un.d_val;
                        break;
                    case DT_JMPREL:
                        jmprel_va = item.d_un.d_ptr;
                        break;
                    case DT_PLTRELSZ:
                        pltrelsz = (size_t)item.d_un.d_val;
                        break;
                    case DT_HASH:
                        hash_va = item.d_un.d_ptr;
                        break;
                    case DT_NEEDED:
                        needed.push_back(item.d_un.d_val);
                        break;
                    default:
                        break;
                }
            }

            uint64_t symtab_off = 0;
            uint64_t strtab_off = 0;

            if (!symtab_va || !strtab_va || !strsz || !prx_va_to_file(prx, symtab_va, symtab_off) || !prx_va_to_file(prx, strtab_va, strtab_off) || symtab_off >= prx.file.size() || strtab_off + strsz > prx.file.size())
            {
                logf(padhook::kError, "manual: the PRX has no usable symbol or string table");
                return false;
            }

            const char* strings = (const char*)(prx.file.data() + strtab_off);
            const Elf64_Sym* symbols = (const Elf64_Sym*)(prx.file.data() + symtab_off);

            size_t symbol_count = (strtab_off > symtab_off ? (size_t)(strtab_off - symtab_off) : 0) / sizeof(Elf64_Sym);
            uint64_t hash_off = 0;

            if (hash_va && prx_va_to_file(prx, hash_va, hash_off) && hash_off + 8 <= prx.file.size())
            {
                uint32_t nchain = 0;
                memcpy(&nchain, prx.file.data() + hash_off + 4, sizeof(nchain));
                if (nchain && (uint64_t)nchain * sizeof(Elf64_Sym) <= prx.file.size() - symtab_off)
                    symbol_count = nchain;
            }

            if (!symbol_count)
            {
                logf(padhook::kError, "manual: the PRX has no usable symbol table size");
                return false;
            }

            uint64_t module_start = 0;
            for (size_t i = 0; i < symbol_count; i++)
            {
                const Elf64_Sym& symbol = symbols[i];
                if (!symbol.st_shndx || !symbol.st_value)
                    continue;
                if (symbol.st_name + 11 > strsz)
                    continue;
                if (memcmp(strings + symbol.st_name, kModuleStartNid, 11) == 0)
                {
                    module_start = symbol.st_value;
                    break;
                }
            }

            if (!module_start)
            {
                logf(padhook::kWarn,
                     "manual: the PRX does not export module_start (%.11s); "
                     "the crt will only run the initialisers",
                     kModuleStartNid);
            }
            else if (module_start >= prx.map_size)
            {
                logf(padhook::kError, "manual: module_start (+%#llx) is outside the image", (unsigned long long)module_start);
                return false;
            }

            Resolver resolver;
            resolver.pid = pid;
            resolver.add(kLibkernelHandle);
            resolver.add(kSystemHandle);

            for (uint64_t name : needed)
            {
                if (name >= strsz)
                    continue;
                const char* library = strings + name;
                uint32_t handle = dynlib_handle_any(pid, library);
                if (handle)
                {
                    logf(padhook::kInfo, "manual: %s is handle %#x", library, handle);
                    resolver.add(handle);
                }
                else
                {
                    logf(padhook::kWarn,
                         "manual: %s is not loaded in the title (the NIDs "
                         "it exports are tried against every other module)",
                         library);
                }
            }

            auto symbol_address = [&](uint32_t index) -> uintptr_t {
                if (index >= symbol_count)
                    return 0;
                uint64_t name = symbols[index].st_name;
                if (name + 11 > strsz)
                    return 0;
                return resolver.find(strings + name);
            };

            size_t relative = 0;
            size_t imported = 0;

            auto apply = [&](uint64_t offset, uint64_t info, int64_t addend) -> bool {
                uint32_t type = reloc_type(info);
                uint32_t symbol = reloc_symbol(info);
                uint64_t value = 0;

                if (offset + sizeof(value) > image.size())
                {
                    logf(padhook::kError, "manual: a relocation at %#llx is outside the image", (unsigned long long)offset);
                    return false;
                }
                if (type == kRelTypeRelative)
                {
                    value = base + (uint64_t)addend;
                    relative++;
                }
                else if (type == kRelTypeJumpSlot || type == kRelTypeGlobDat || type == kRelTypeAbs64)
                {
                    uintptr_t address = symbol_address(symbol);
                    if (!address)
                    {
                        const char* name = symbol < symbol_count ? strings + symbols[symbol].st_name : "";
                        logf(padhook::kWarn,
                             "manual: %u (\"%.11s\") is not exported by any "
                             "module loaded in the title; binding the relocation at %#llx to a "
                             "stub that returns 0",
                             symbol, name, (unsigned long long)offset);
                        address = returning_stub();
                        if (!address)
                            return false;
                    }
                    value = (uint64_t)address;
                    if (type != kRelTypeJumpSlot)
                        value += (uint64_t)addend;
                    imported++;
                }
                else
                {
                    logf(padhook::kError, "manual: relocation type %u at %#llx is not supported", type, (unsigned long long)offset);
                    return false;
                }
                memcpy(image.data() + offset, &value, sizeof(value));
                return true;
            };

            if (rela_va && relasz)
            {
                uint64_t offset = 0;
                if (!prx_va_to_file(prx, rela_va, offset) || offset + relasz > prx.file.size() || relaent < sizeof(Elf64_Rela))
                {
                    logf(padhook::kError, "manual: the relocation table is unusable");
                    return false;
                }
                for (size_t done = 0; done + sizeof(Elf64_Rela) <= relasz; done += relaent)
                {
                    Elf64_Rela rela;
                    memcpy(&rela, prx.file.data() + offset + done, sizeof(rela));
                    if (!apply(rela.r_offset, rela.r_info, rela.r_addend))
                        return false;
                }
            }

            if (jmprel_va && pltrelsz)
            {
                uint64_t offset = 0;
                if (!prx_va_to_file(prx, jmprel_va, offset) || offset + pltrelsz > prx.file.size())
                {
                    logf(padhook::kError, "manual: the PLT relocation table is unusable");
                    return false;
                }
                for (size_t done = 0; done + sizeof(Elf64_Rela) <= pltrelsz; done += sizeof(Elf64_Rela))
                {
                    Elf64_Rela rela;
                    memcpy(&rela, prx.file.data() + offset + done, sizeof(rela));
                    if (!apply(rela.r_offset, rela.r_info, rela.r_addend))
                        return false;
                }
            }

            start_address = module_start ? base + module_start : 0;
            entry = prx.init ? base + prx.init : start_address;

            logf(padhook::kInfo,
                 "manual: %zu relative and %zu imported relocation(s) "
                 "applied (%zu bound to returning stubs); entry %#llx, module_start %#llx",
                 relative, imported, stubs, (unsigned long long)entry, (unsigned long long)start_address);
            return true;
        }

        padhook::Result manual_load(pid_t pid, uintptr_t context, const ManualPrx& prx, const std::string& path, int seconds)
        {
            long deadline = now_ms() + (long)seconds * 1000L;
            uint32_t wanted[2] = {1, 4};
            uint32_t state = 0;

            if (!wait_for_state(pid, context, wanted, 2, deadline, state))
            {
                if (state == 6)
                    logf(padhook::kWarn,
                         "manual: the stub is still inside sceKernelMmap "
                         "after %d s; the mapping call did not return",
                         seconds);
                else
                    logf(padhook::kWarn,
                         "manual: the game has not read the pad yet (state "
                         "%u); the hook stays armed",
                         state);
                return padhook::Result::Pending;
            }

            uint64_t base = 0;
            if (!proc_read(pid, context + kContextMapBase, &base, sizeof(base)))
            {
                logf(padhook::kError, "manual: cannot read the mapping base");
                return padhook::Result::Failed;
            }

            if (state == 4)
            {
                logf(padhook::kError,
                     "manual: the title refused to map %zu bytes (%#llx): "
                     "PROT_EXEC on anonymous memory is not available in this process",
                     prx.map_size, (unsigned long long)base);
                return padhook::Result::Failed;
            }
            if (!base)
            {
                logf(padhook::kError, "manual: the title reported a null mapping");
                return padhook::Result::Failed;
            }

            logf(padhook::kInfo, "manual: the title mapped %zu bytes at %#lx", prx.map_size, (unsigned long)base);

            std::vector<uint8_t> image;
            uint64_t entry = 0;
            uint64_t module_start = 0;

            if (!build_image(pid, prx, base, image, entry, module_start))
                return padhook::Result::Failed;
            if (!proc_write(pid, base, image.data(), image.size()))
            {
                logf(padhook::kError, "manual: writing %zu bytes at %#lx failed", image.size(), (unsigned long)base);
                return padhook::Result::Failed;
            }

            std::vector<uint8_t> check(0x40, 0);
            if (!proc_read(pid, base, check.data(), check.size()) || memcmp(check.data(), image.data(), check.size()) != 0)
            {
                logf(padhook::kError, "manual: the image did not survive the write");
                return padhook::Result::Failed;
            }

            int protection = kernel_get_vmem_protection(pid, (intptr_t)base, (size_t)prx.map_size);

            if (protection != (PROT_READ | PROT_WRITE))
            {
                logf(padhook::kError,
                     "manual: the image mapping reports protection %d "
                     "instead of RW (3); the vm_map layout does not match this firmware, "
                     "so it is left untouched",
                     protection);
                return padhook::Result::Failed;
            }
            if (kernel_mprotect(pid, (intptr_t)base, (size_t)prx.map_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
            {
                logf(padhook::kError, "manual: cannot raise the image mapping to RWX (errno %d)", errno);
                return padhook::Result::Failed;
            }

            protection = kernel_get_vmem_protection(pid, (intptr_t)base, (size_t)prx.map_size);
            if ((protection & PROT_EXEC) == 0)
            {
                logf(padhook::kError,
                     "manual: the image mapping is still not executable "
                     "(protection %d); refusing to jump into it",
                     protection);
                return padhook::Result::Failed;
            }
            logf(padhook::kInfo, "manual: the image mapping is protection %d (RWX) at %#lx", protection, (unsigned long)base);

            if (!proc_write(pid, context + kContextModuleStart, &module_start, sizeof(module_start)) || !proc_write(pid, context + kContextEntryFn, &entry, sizeof(entry)))
            {
                logf(padhook::kError, "manual: cannot publish the entry point");
                return padhook::Result::Failed;
            }

            uint32_t release = 2;
            if (!proc_write(pid, context + kContextState, &release, sizeof(release)))
            {
                logf(padhook::kError, "manual: cannot release the stub");
                return padhook::Result::Failed;
            }

            logf(padhook::kInfo,
                 "manual: %s is mapped at %#lx; calling %#llx (module_start "
                 "%#llx) from the pad hook",
                 path.c_str(), (unsigned long)base, (unsigned long long)entry, (unsigned long long)module_start);

            long finish = now_ms() + (long)seconds * 1000L;
            uint32_t finished[2] = {5, 4};

            if (!wait_for_state(pid, context, finished, 2, finish, state))
            {
                logf(padhook::kWarn,
                     "manual: the entry has not returned after %d s (state "
                     "%u); the plugin may still be starting",
                     seconds, state);
                return padhook::Result::Loaded;
            }
            if (state == 4)
            {
                logf(padhook::kError, "manual: the stub reported an error");
                return padhook::Result::Failed;
            }

            int32_t result = 0;
            proc_read(pid, context + kContextEntryRet, &result, sizeof(result));
            logf(padhook::kInfo, "manual: module_start returned %d", (int)result);
            return padhook::Result::Loaded;
        }

    }
}
