/*
 * COFF Loader Project
 * -------------------
 * This is a re-implementation of a COFF loader, with a BOF compatibility layer
 * it's meant to provide functional example of loading a COFF file in memory
 * and maybe be useful.
 */
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#if defined(_WIN32)
#include <windows.h>
#include "beacon_compatibility.h"
#endif

#include "COFFLoader.h"

/* Enable or disable debug output if testing or adding new relocation types */
#ifdef DEBUG
#define DEBUG_PRINT(x, ...) printf(x, ##__VA_ARGS__)
#else
#define DEBUG_PRINT(x, ...)
#endif

/* Defining symbols for the OS version, will try to define anything that is
 * different between the arch versions by specifying them here. */
#if defined(__x86_64__) || defined(_WIN64)
#define PREPENDSYMBOLVALUE "__imp_"
#else
#define PREPENDSYMBOLVALUE "__imp__"
#endif

/* Failure codes returned by RunCOFF and LoadAndRun. */
#define COFFLOADER_ERR_ARGS 1
#define COFFLOADER_ERR_FORMAT 2
#define COFFLOADER_ERR_IMPORT 3
#define COFFLOADER_ERR_SYMBOL 4
#define COFFLOADER_ERR_RANGE 5
#define COFFLOADER_ERR_MEMORY 6
#define COFFLOADER_ERR_RELOC 7

/* Symbol from the last failed load, for the caller's diagnostic. */
static char coffloader_last_symbol[256];

static void coffloader_clear_error(void)
{
    coffloader_last_symbol[0] = '\0';
}

static void coffloader_set_symbol(const char *symbol)
{
    size_t length = 0;

    coffloader_clear_error();
    if (symbol == NULL)
    {
        return;
    }
    while (symbol[length] != '\0' && length < sizeof(coffloader_last_symbol) - 1)
    {
        coffloader_last_symbol[length] = symbol[length];
        length++;
    }
    coffloader_last_symbol[length] = '\0';
}

const char *LastErrorSymbol(void)
{
    return coffloader_last_symbol;
}

#define COFFLOADER_RETURN_VAL_IF(expr, val, fmt, ...) \
    if ((expr))                                       \
    {                                                 \
        DEBUG_PRINT(fmt, ##__VA_ARGS__);              \
        coffloader_clear_error();                     \
        return val;                                   \
    }

unsigned char *unhexlify(unsigned char *value, int *outlen)
{
    unsigned char *retval = NULL;
    char byteval[3] = {0};
    unsigned int counter = 0;
    int counter2 = 0;
    char character = 0;
    if (value == NULL)
    {
        return NULL;
    }
    DEBUG_PRINT("Unhexlify Strlen: %lu\n", (long unsigned int)strlen((char *)value));
    if (strlen((char *)value) % 2 != 0)
    {
        DEBUG_PRINT("Either value is NULL, or the hexlified string isn't valid\n");
        goto errcase;
    }

    retval = calloc(strlen((char *)value) + 1, 1);
    if (retval == NULL)
    {
        goto errcase;
    }

    counter2 = 0;
    for (counter = 0; counter < strlen((char *)value); counter += 2)
    {
        memcpy(byteval, value + counter, 2);
        character = (char)strtol(byteval, NULL, 16);
        memcpy(retval + counter2, &character, 1);
        counter2++;
    }
    *outlen = counter2;

errcase:
    return retval;
}

/* Helper to just get the contents of a file, used for testing. Real
 * implementations of this in an agent would use the tasking from the
 * C2 server for this */
unsigned char *getContents(char *filepath, uint32_t *outsize)
{
    FILE *fin = NULL;
    uint32_t fsize = 0;
    size_t readsize = 0;
    unsigned char *buffer = NULL;
    unsigned char *tempbuffer = NULL;

    fin = fopen(filepath, "rb");
    if (fin == NULL)
    {
        return NULL;
    }
    fseek(fin, 0, SEEK_END);
    fsize = ftell(fin);
    fseek(fin, 0, SEEK_SET);
    tempbuffer = calloc(fsize, 1);
    if (tempbuffer == NULL)
    {
        fclose(fin);
        return NULL;
    }
    memset(tempbuffer, 0, fsize);
    readsize = fread(tempbuffer, 1, fsize, fin);

    fclose(fin);
    buffer = calloc(readsize, 1);
    if (buffer == NULL)
    {
        free(tempbuffer);
        return NULL;
    }
    memset(buffer, 0, readsize);
    memcpy(buffer, tempbuffer, readsize - 1);
    free(tempbuffer);
    *outsize = fsize;
    return buffer;
}

static BOOL starts_with(const char *string, const char *substring)
{
    return strncmp(string, substring, strlen(substring)) == 0;
}

/* Helper function to process a symbol string, determine what function and
 * library its from, and return the right function pointer. Will need to
 * implement in the loading of the beacon internal functions, or any other
 * internal functions you want to have available. */

#if defined(_WIN32)
/* MinGW emits a bare snprintf import, but msvcrt.dll exports _snprintf and
 * ucrtbase does not consistently export snprintf by that name. Route it back
 * into the loader's own CRT, where the symbol was resolved at link time. */
static int coff_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n;
}

/* Resolve a bare CRT/system import (e.g. memcpy, memset, strlen) that mingw
 * emitted without a library prefix. These live in the C runtime DLLs. */
static void *resolve_crt_symbol(const char *name)
{
    static const char *crt_dlls[] = {
        "msvcrt.dll",
        "ucrtbase.dll",
        "ntdll.dll",
        "kernel32.dll",
    };
    size_t i;

    if (name == NULL || name[0] == '\0')
    {
        return NULL;
    }
    if (strcmp(name, "snprintf") == 0)
    {
        return (void *)coff_snprintf;
    }

    for (i = 0; i < sizeof(crt_dlls) / sizeof(crt_dlls[0]); i++)
    {
        HMODULE h = LoadLibraryA(crt_dlls[i]);
        if (h != NULL)
        {
            void *addr = GetProcAddress(h, name);
            if (addr != NULL)
            {
                return addr;
            }
        }
    }
    return NULL;
}
#endif

void *process_symbol(char *symbolstring)
{
    void *functionaddress = NULL;
    char localcopy[1024] = {0};
    char *locallib = NULL;
    char *localfunc = NULL;
    char *crt_name = NULL;
#if defined(_WIN32)
    int tempcounter = 0;
    HMODULE llHandle = NULL;
#endif

    strncpy(localcopy, symbolstring, sizeof(localcopy) - 1);
#if defined(_WIN32)
    {
        const char *host_symbol = symbolstring;
        if (starts_with(symbolstring, PREPENDSYMBOLVALUE))
            host_symbol = symbolstring + strlen(PREPENDSYMBOLVALUE);
        functionaddress = beacon_host_lookup(host_symbol);
        if (functionaddress != NULL)
            return functionaddress;
    }
#endif
    if (starts_with(symbolstring, PREPENDSYMBOLVALUE "Beacon") || starts_with(symbolstring, PREPENDSYMBOLVALUE "toWideChar") ||
        starts_with(symbolstring, PREPENDSYMBOLVALUE "GetProcAddress") || starts_with(symbolstring, PREPENDSYMBOLVALUE "LoadLibraryA") ||
        starts_with(symbolstring, PREPENDSYMBOLVALUE "GetModuleHandleA") || starts_with(symbolstring, PREPENDSYMBOLVALUE "FreeLibrary") ||
        starts_with(symbolstring, "__C_specific_handler"))
    {
        if (strcmp(symbolstring, "__C_specific_handler") == 0)
        {
            localfunc = symbolstring;
            return InternalFunctions[29][1];
        }
        else
        {
            localfunc = symbolstring + strlen(PREPENDSYMBOLVALUE);
        }
        DEBUG_PRINT("\t\tInternalFunction: %s\n", localfunc);
        /* TODO: Get internal symbol here and set to functionaddress, then
         * return the pointer to the internal function*/
#if defined(_WIN32)
        for (tempcounter = 0; tempcounter < 30; tempcounter++)
        {
            if (InternalFunctions[tempcounter][0] != NULL)
            {
                if (starts_with(localfunc, (char *)(InternalFunctions[tempcounter][0])))
                {
                    functionaddress = (void *)InternalFunctions[tempcounter][1];
                    return functionaddress;
                }
            }
        }
#endif
    }
    else if (strncmp(symbolstring, PREPENDSYMBOLVALUE, strlen(PREPENDSYMBOLVALUE)) == 0)
    {
        DEBUG_PRINT("\t\tYep its an external symbol\n");
        locallib = localcopy + strlen(PREPENDSYMBOLVALUE);

        locallib = strtok(locallib, "$");
        localfunc = strtok(NULL, "$");
        if (localfunc == NULL)
        {
            /* __imp_memcpy (no $library prefix): a bare CRT import. */
            crt_name = locallib;
        }
        else
        {
            localfunc = strtok(localfunc, "@");
            DEBUG_PRINT("\t\tLibrary: %s\n", locallib);
            DEBUG_PRINT("\t\tFunction: %s\n", localfunc);
            /* Resolve the symbols here, and set the functionpointervalue */
#if defined(_WIN32)
            llHandle = LoadLibraryA(locallib);
            DEBUG_PRINT("\t\tHandle: 0x%lx\n", llHandle);
            functionaddress = GetProcAddress(llHandle, localfunc);
            DEBUG_PRINT("\t\tProcAddress: 0x%p\n", functionaddress);
#endif
        }
    }
    else
    {
        /* Bare external symbol without the __imp_ prefix, e.g. memcpy. */
        crt_name = symbolstring;
    }

#if defined(_WIN32)
    if (functionaddress == NULL && crt_name != NULL)
    {
        functionaddress = resolve_crt_symbol(crt_name);
    }
#endif

    return functionaddress;
}

int LoadAndRun(char *argsBuffer, uint32_t bufferSize, goCallback callback)
{
#if defined(_WIN32)
    // argsBuffer:  functionname |coff_data |  args_data
    datap parser;
    char *functionName;
    unsigned char *coff_data = NULL;
    unsigned char *arguments_data = NULL;
    int filesize = 0;
    int arguments_size = 0;

    coffloader_clear_error();
    BeaconDataParse(&parser, argsBuffer, bufferSize);
    functionName = BeaconDataExtract(&parser, NULL);
    if (functionName == NULL)
    {
        return COFFLOADER_ERR_ARGS;
    }
    coff_data = (unsigned char *)BeaconDataExtract(&parser, &filesize);
    if (coff_data == NULL)
    {
        return COFFLOADER_ERR_ARGS;
    }
    arguments_data = (unsigned char *)BeaconDataExtract(&parser, &arguments_size);
    if (arguments_data == NULL)
    {
        return COFFLOADER_ERR_ARGS;
    }

    return RunCOFF(functionName, coff_data, filesize, arguments_data, arguments_size, callback);
#else
    return 0;
#endif
}
static bool coff_symbol_is_defined(struct coff_sym *symbol)
{
    return symbol->SectionNumber > 0;
}

static bool coff_symbol_is_external(struct coff_sym *symbol)
{
    return symbol->StorageClass == IMAGE_SYM_CLASS_EXTERNAL || symbol->StorageClass == IMAGE_SYM_CLASS_EXTERNAL_DEF;
}

/* Just a generic runner for testing, this is pretty much just a reference
 * implementation, return values will need to be checked, more relocation
 * types need to be handled, and needs to have different arguments for use
 * in any agent. */
int RunCOFF(char *functionname, unsigned char *coff_data, uint32_t filesize, unsigned char *argumentdata, int argumentSize, goCallback callback)
{
    coff_sect_t *coff_sect_ptr = NULL;
    coff_reloc_t *coff_reloc_ptr = NULL;
    int retcode = 0;
    int counter = 0;
    int reloccount = 0;
    unsigned int tempcounter = 0;
    char *outdata = NULL; // sliver
    int outdataSize = 0;  // sliver
    char *symbol_name = NULL;

    coffloader_clear_error();
    COFFLOADER_RETURN_VAL_IF(functionname == NULL, COFFLOADER_ERR_ARGS, "Function name is NULL\n");
    COFFLOADER_RETURN_VAL_IF(coff_data == NULL, COFFLOADER_ERR_ARGS, "Can't execute NULL\n");
    COFFLOADER_RETURN_VAL_IF(filesize == 0, COFFLOADER_ERR_FORMAT, "COFF file size is 0\n");
    COFFLOADER_RETURN_VAL_IF(filesize < sizeof(struct coff_file_header), COFFLOADER_ERR_FORMAT,
                             "COFF file size too small for a COFF file header\n");

    struct coff_file_header *coff_header_ptr = (struct coff_file_header *)coff_data;

    COFFLOADER_RETURN_VAL_IF(coff_header_ptr->PointerToSymbolTable < sizeof(struct coff_file_header),
                             COFFLOADER_ERR_FORMAT, "COFF symbol table offset is inside the file header\n");
    COFFLOADER_RETURN_VAL_IF(filesize < coff_header_ptr->PointerToSymbolTable, COFFLOADER_ERR_FORMAT,
                             "COFF symbol table offset exceeds file size\n");

    // Byte index of the strtab/end of symtab
    size_t coff_strtab_index =
        coff_header_ptr->PointerToSymbolTable + coff_header_ptr->NumberOfSymbols * sizeof(struct coff_sym);

    COFFLOADER_RETURN_VAL_IF(filesize < coff_strtab_index, COFFLOADER_ERR_FORMAT, "COFF symbol table exceeds COFF file size\n");
    COFFLOADER_RETURN_VAL_IF(filesize < coff_strtab_index + sizeof(uint32_t), COFFLOADER_ERR_FORMAT,
                             "COFF string table offset exceeds COFF file size\n");

    uint32_t coff_strtab_size = *(uint32_t *)(coff_data + coff_strtab_index);

    COFFLOADER_RETURN_VAL_IF(filesize < coff_strtab_index + coff_strtab_size, COFFLOADER_ERR_FORMAT,
                             "COFF string table exceeds COFF file size\n");
    COFFLOADER_RETURN_VAL_IF(filesize != coff_strtab_index + coff_strtab_size, COFFLOADER_ERR_FORMAT,
                             "COFF file contains extraneous data\n");

    struct coff_sym *coff_sym_ptr = (struct coff_sym *)(coff_data + coff_header_ptr->PointerToSymbolTable);

#ifdef _WIN32
    void *funcptrlocation = NULL;
    size_t offsetvalue = 0;
#endif
    char *entryfuncname = functionname;
#if defined(__x86_64__) || defined(_WIN64)
#ifdef _WIN32
    uint64_t longoffsetvalue = 0;
#endif
#else
    /* Set the input function name to match the 32 bit version */
    entryfuncname = calloc(strlen(functionname) + 2, 1);
    if (entryfuncname == NULL)
    {
        return COFFLOADER_ERR_MEMORY;
    }
    (void)sprintf(entryfuncname, "_%s", functionname);
#endif
    HMODULE kern = GetModuleHandleA("kernel32.dll");
    InternalFunctions[29][1] = (unsigned char *)GetProcAddress(kern, "__C_specific_handler");
    DEBUG_PRINT("found address of %x\n", InternalFunctions[29][1]);
#ifdef _WIN32
    /* NOTE: I just picked a size, look to see what is max/normal. */
    char **sectionMapping = NULL;
#ifdef DEBUG
    int *sectionSize = NULL;
#endif
    void (*foo)(char *in, unsigned long datalen);
    void **functionMapping = NULL;
    unsigned char *trampolineMapping = NULL;
    int functionMappingCount = 0;
    int trampolineCount = 0;
    int relocationCount = 0;
#endif
    /* Buffer to hold the symbol short name if the symbol has no trailing NULL byte */
    char symbol_shortname_buffer[9] = {0};

    DEBUG_PRINT("Machine 0x%X\n", coff_header_ptr->Machine);
    DEBUG_PRINT("Number of sections: %d\n", coff_header_ptr->NumberOfSections);
    DEBUG_PRINT("TimeDateStamp : %X\n", coff_header_ptr->TimeDateStamp);
    DEBUG_PRINT("PointerToSymbolTable : 0x%X\n", coff_header_ptr->PointerToSymbolTable);
    DEBUG_PRINT("NumberOfSymbols: %u\n", coff_header_ptr->NumberOfSymbols);
    DEBUG_PRINT("OptionalHeaderSize: %d\n", coff_header_ptr->SizeOfOptionalHeader);
    DEBUG_PRINT("Characteristics: %d\n", coff_header_ptr->Characteristics);
    DEBUG_PRINT("\n");
    /* Actually allocate an array to keep track of the sections */
    sectionMapping = (char **)calloc(sizeof(char *) * (coff_header_ptr->NumberOfSections + 1), 1);
#ifdef DEBUG
    sectionSize = (int *)calloc(sizeof(int) * (coff_header_ptr->NumberOfSections + 1), 1);
#endif
    if (sectionMapping == NULL)
    {
        DEBUG_PRINT("Failed to allocate sectionMapping\n");
        retcode = COFFLOADER_ERR_MEMORY;
        goto cleanup;
    }

    /* Handle the allocation and copying of the sections we're going to use
     * for right now I'm just VirtualAlloc'ing memory, this can be changed to
     * other methods, but leaving that up to the person implementing it. */
    for (counter = 0; counter < coff_header_ptr->NumberOfSections; counter++)
    {
        coff_sect_ptr = (coff_sect_t *)(coff_data + sizeof(coff_file_header_t) + (sizeof(coff_sect_t) * counter));
        DEBUG_PRINT("Name: %s\n", coff_sect_ptr->Name);
        DEBUG_PRINT("VirtualSize: 0x%X\n", coff_sect_ptr->VirtualSize);
        DEBUG_PRINT("VirtualAddress: 0x%X\n", coff_sect_ptr->VirtualAddress);
        DEBUG_PRINT("SizeOfRawData: 0x%X\n", coff_sect_ptr->SizeOfRawData);
        DEBUG_PRINT("PointerToRelocations: 0x%X\n", coff_sect_ptr->PointerToRelocations);
        DEBUG_PRINT("PointerToRawData: 0x%X\n", coff_sect_ptr->PointerToRawData);
        DEBUG_PRINT("NumberOfRelocations: %d\n", coff_sect_ptr->NumberOfRelocations);
        relocationCount += coff_sect_ptr->NumberOfRelocations;
        /* NOTE: When changing the memory loading information of the loader,
         * you'll want to use this field and the defines from the Section
         * Flags table of Microsofts page, some defined in COFFLoader.h */
        DEBUG_PRINT("Characteristics: %x\n", coff_sect_ptr->Characteristics);
#ifdef _WIN32
        DEBUG_PRINT("Allocating 0x%x bytes\n", coff_sect_ptr->VirtualSize);
        /* NOTE: Might want to allocate as PAGE_READWRITE and VirtualProtect
         * before execution to either PAGE_READWRITE or PAGE_EXECUTE_READ
         * depending on the Section Characteristics. Parse them all again
         * before running and set the memory permissions. */
        if (coff_sect_ptr->SizeOfRawData > 0)
        {
            sectionMapping[counter] = VirtualAlloc(NULL, coff_sect_ptr->SizeOfRawData, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_EXECUTE_READWRITE);
#ifdef DEBUG
            sectionSize[counter] = coff_sect_ptr->SizeOfRawData;
#endif
            if (sectionMapping[counter] == NULL)
            {
                DEBUG_PRINT("Failed to allocate memory\n");
                retcode = COFFLOADER_ERR_MEMORY;
                goto cleanup;
            }
            DEBUG_PRINT("Allocated section %d at %p\n", counter, sectionMapping[counter]);
            if (coff_sect_ptr->PointerToRawData != 0)
            {
                memcpy(sectionMapping[counter], coff_data + coff_sect_ptr->PointerToRawData, coff_sect_ptr->SizeOfRawData);
            }
            else
            {
                memset(sectionMapping[counter], 0, coff_sect_ptr->SizeOfRawData);
            }
        }
#endif
    }
    DEBUG_PRINT("Total Relocations: %d\n", relocationCount);
    /* Allocate and setup the GOT for functions, same here as above. */
    /* Actually allocate enough for worst case every relocation, may not be needed, but hey better safe than sorry */
#ifdef _WIN32
    if (relocationCount > 0)
    {
#ifdef _WIN64
        functionMapping = (void **)VirtualAlloc(NULL, relocationCount * 8, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_EXECUTE_READWRITE);
#else
        functionMapping = (void **)VirtualAlloc(NULL, relocationCount * 8, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_EXECUTE_READWRITE);
#endif
        if (functionMapping == NULL)
        {
            DEBUG_PRINT("Failed to allocate functionMapping\n");
            retcode = COFFLOADER_ERR_MEMORY;
            goto cleanup;
        }
    }

    /* Near-executable stub region for direct calls to far CRT/system symbols
     * (e.g. memcpy). A 32-bit relative call cannot reach msvcrt.dll from a
     * MEM_TOP_DOWN BOF section, so we jump through a nearby stub instead. */
    if (relocationCount > 0)
    {
        trampolineMapping = (unsigned char *)VirtualAlloc(NULL, relocationCount * 16, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_EXECUTE_READWRITE);
        if (trampolineMapping == NULL)
        {
            DEBUG_PRINT("Failed to allocate trampolineMapping\n");
            retcode = COFFLOADER_ERR_MEMORY;
            goto cleanup;
        }
        DEBUG_PRINT("Allocated trampoline region at %p (%d bytes)\n", trampolineMapping, relocationCount * 16);
    }
#endif

    /* Start parsing the relocations, and *hopefully* handle them correctly. */
    for (counter = 0; counter < coff_header_ptr->NumberOfSections; counter++)
    {
        DEBUG_PRINT("Doing Relocations of section: %d\n", counter);
        coff_sect_ptr = (coff_sect_t *)(coff_data + sizeof(coff_file_header_t) + (sizeof(coff_sect_t) * counter));
        coff_reloc_ptr = (coff_reloc_t *)(coff_data + coff_sect_ptr->PointerToRelocations);
        for (reloccount = 0; reloccount < coff_sect_ptr->NumberOfRelocations; reloccount++)
        {
            DEBUG_PRINT("\tVirtualAddress: 0x%X\n", coff_reloc_ptr->VirtualAddress);
            DEBUG_PRINT("\tSymbolTableIndex: 0x%X\n", coff_reloc_ptr->SymbolTableIndex);
            DEBUG_PRINT("\tType: 0x%X\n", coff_reloc_ptr->Type);

            /* Check if the symbol name is a long symbol name */
            if (coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].first.value[0] == 0)
            {
                /* Long symbol name from the string table */

                symbol_name = ((char *)(coff_sym_ptr + coff_header_ptr->NumberOfSymbols)) + coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].first.value[1];
            }
            else
            {
                /* Short symbol name */

                /* If the short symbol name is 8 bytes in length, it is not NULL
                 * terminated. Copy it to a temporary buffer to add the NULL terminator. */
                if (coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].first.Name[7] != '\0')
                {
                    strncpy_s(
                        symbol_shortname_buffer,
                        sizeof(symbol_shortname_buffer),
                        &coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].first.Name[0],
                        sizeof(coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].first.Name));

                    symbol_name = symbol_shortname_buffer;
                }
                else
                {
                    symbol_name = &coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].first.Name[0];
                }
            }

            DEBUG_PRINT("\tSymNamePtr: %p\n", symbol_name);
            DEBUG_PRINT("\tSymName: %s\n", symbol_name);
            DEBUG_PRINT("\tSectionNumber: 0x%X\n", coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].SectionNumber);

            /* Check if the target symbol is a local symbol or an external undefined symbol
             * and resolve it */
            if (coff_symbol_is_defined(&coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex]))
            {
                /* Locally defined symbol. Find the mapped address. */
                funcptrlocation = sectionMapping[coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].SectionNumber - 1];

                funcptrlocation = (void *)((char *)funcptrlocation + coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].Value);
            }
            else if (coff_symbol_is_external(&coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex]) && coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].Value == 0)
            {
                /* Imported symbol. Resolve it and map it in */
                funcptrlocation = process_symbol(symbol_name);
                if (funcptrlocation == NULL)
                {
                    DEBUG_PRINT("Failed resolving imported symbol '%s'\n", symbol_name);
                    coffloader_set_symbol(symbol_name);
                    retcode = COFFLOADER_ERR_IMPORT;
                    goto cleanup;
                }

                /* __imp_* symbols are DLL imports accessed through an import
                 * address slot: route them through the local function table so
                 * indirect calls (call [rip+x]) dereference correctly. Bare
                 * symbols (e.g. memcpy) are direct calls: patch them straight
                 * to the resolved address. */
                if (starts_with(symbol_name, PREPENDSYMBOLVALUE))
                {
                    /* Map the imported symbol address to the local import table */
                    functionMapping[functionMappingCount] = funcptrlocation;

                    /* Get the address of the imported symbol mapped in the local import
                     * table for the relocation target */
                    funcptrlocation = &functionMapping[functionMappingCount];

                    /* Increment the number of mapped imported functions */
                    functionMappingCount += 1;
                }
                else
                {
                    /* Bare symbol (direct call): emit a nearby jump stub so the
                     * 32-bit relative relocation stays in range. */
                    unsigned char *stub;
                    if (trampolineMapping == NULL || trampolineCount >= relocationCount)
                    {
                        DEBUG_PRINT("Trampoline overflow for symbol %s\n", symbol_name);
                        coffloader_set_symbol(symbol_name);
                        retcode = COFFLOADER_ERR_RELOC;
                        goto cleanup;
                    }
                    stub = trampolineMapping + (trampolineCount * 16);
                    DEBUG_PRINT("Trampoline for %s at %p -> %p\n", symbol_name, stub, funcptrlocation);
#ifdef _WIN64
                    stub[0] = 0x48; /* mov rax, imm64 */
                    stub[1] = 0xB8;
                    /* The opcode bytes make the immediate unaligned. */
                    {
                        uint64_t target = (uint64_t)(uintptr_t)funcptrlocation;
                        memcpy(stub + 2, &target, sizeof(target));
                    }
                    stub[10] = 0xFF; /* jmp rax */
                    stub[11] = 0xE0;
#else
                    stub[0] = 0xB8; /* mov eax, imm32 */
                    {
                        uint32_t target = (uint32_t)(uintptr_t)funcptrlocation;
                        memcpy(stub + 1, &target, sizeof(target));
                    }
                    stub[5] = 0xFF; /* jmp eax */
                    stub[6] = 0xE0;
#endif
                    funcptrlocation = stub;
                    trampolineCount += 1;
                }
            }
            else
            {
                /* Relocation to an undefined symbol */
                DEBUG_PRINT("Relocation %d in section index %d references undefined symbol %s\n", reloccount, counter, symbol_name);
                coffloader_set_symbol(symbol_name);
                retcode = COFFLOADER_ERR_SYMBOL;
                goto cleanup;
            }

#ifdef _WIN32
#ifdef _WIN64
            /* Type == 1 relocation is the 64-bit VA of the relocation target */
            if (coff_reloc_ptr->Type == IMAGE_REL_AMD64_ADDR64)
            {
                memcpy(&longoffsetvalue, sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, sizeof(uint64_t));
                DEBUG_PRINT("\tReadin longOffsetValue : 0x%llX\n", longoffsetvalue);
                longoffsetvalue += (uint64_t)funcptrlocation;
                DEBUG_PRINT("\tModified longOffsetValue : 0x%llX Base Address: %p\n", longoffsetvalue, funcptrlocation);
                memcpy(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, &longoffsetvalue, sizeof(uint64_t));
            }
            /* This is Type == 3 relocation code */
            else if (coff_reloc_ptr->Type == IMAGE_REL_AMD64_ADDR32NB)
            {
                memcpy(&offsetvalue, sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\tReadin OffsetValue : 0x%0X\n", offsetvalue);
                DEBUG_PRINT("\t\tReferenced Section: 0x%X\n", sectionMapping[coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].SectionNumber - 1] + offsetvalue);
                DEBUG_PRINT("\t\tEnd of Relocation Bytes: 0x%X\n", sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4);
                if (((char *)(sectionMapping[coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].SectionNumber - 1] + offsetvalue) - (char *)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4)) > 0xffffffff)
                {
                    DEBUG_PRINT("Relocations > 2 gigs away, exiting\n");
                    coffloader_set_symbol(symbol_name);
                    retcode = COFFLOADER_ERR_RANGE;
                    goto cleanup;
                }
                offsetvalue = ((char *)(sectionMapping[coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].SectionNumber - 1] + offsetvalue) - (char *)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4));
                offsetvalue += coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].Value;
                DEBUG_PRINT("\tSetting 0x%p to OffsetValue: 0x%X\n", sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, &offsetvalue, sizeof(uint32_t));
            }
            /* This is Type == 4 relocation code, this is either a relocation to a global
             * or imported symbol */
            else if (coff_reloc_ptr->Type == IMAGE_REL_AMD64_REL32)
            {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\t\tReadin offset value: 0x%X\n", offsetvalue);

                if (llabs((long long)funcptrlocation - (long long)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4)) > 0x7fffffff)
                {
                    DEBUG_PRINT("Relocations > 2 gigs away, exiting\n");
                    coffloader_set_symbol(symbol_name);
                    retcode = COFFLOADER_ERR_RANGE;
                    goto cleanup;
                }

                offsetvalue += ((size_t)funcptrlocation - ((size_t)sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4));
                DEBUG_PRINT("\t\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, &offsetvalue, sizeof(uint32_t));
            }
            else if (coff_reloc_ptr->Type == IMAGE_REL_AMD64_REL32_1)
            {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\t\tReadin offset value: 0x%X\n", offsetvalue);

                if (llabs((long long)funcptrlocation - (long long)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4 + 1)) > 0x7fffffff)
                {
                    DEBUG_PRINT("Relocations > 2 gigs away, exiting\n");
                    coffloader_set_symbol(symbol_name);
                    retcode = COFFLOADER_ERR_RANGE;
                    goto cleanup;
                }

                offsetvalue += (size_t)funcptrlocation - ((size_t)sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4 + 1);
                DEBUG_PRINT("\t\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, &offsetvalue, sizeof(uint32_t));
            }

            else if (coff_reloc_ptr->Type == IMAGE_REL_AMD64_REL32_2)
            {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\t\tReadin offset value: 0x%X\n", offsetvalue);

                if (llabs((long long)funcptrlocation - (long long)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4 + 2)) > 0x7fffffff)
                {
                    DEBUG_PRINT("Relocations > 2 gigs away, exiting\n");
                    coffloader_set_symbol(symbol_name);
                    retcode = COFFLOADER_ERR_RANGE;
                    goto cleanup;
                }

                offsetvalue += (size_t)funcptrlocation - ((size_t)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4 + 2));
                DEBUG_PRINT("\t\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, &offsetvalue, sizeof(uint32_t));
            }

            else if (coff_reloc_ptr->Type == IMAGE_REL_AMD64_REL32_3)
            {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\t\tReadin offset value: 0x%X\n", offsetvalue);

                if (llabs((long long)funcptrlocation - (long long)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4 + 3)) > 0x7fffffff)
                {
                    DEBUG_PRINT("Relocations > 2 gigs away, exiting\n");
                    coffloader_set_symbol(symbol_name);
                    retcode = COFFLOADER_ERR_RANGE;
                    goto cleanup;
                }

                offsetvalue += (size_t)funcptrlocation - ((size_t)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4 + 3));
                DEBUG_PRINT("\t\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, &offsetvalue, sizeof(uint32_t));
            }

            else if (coff_reloc_ptr->Type == IMAGE_REL_AMD64_REL32_4)
            {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\t\tReadin offset value: 0x%X\n", offsetvalue);

                if (llabs((long long)funcptrlocation - (long long)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4 + 4)) > 0x7fffffff)
                {
                    DEBUG_PRINT("Relocations > 2 gigs away, exiting\n");
                    coffloader_set_symbol(symbol_name);
                    retcode = COFFLOADER_ERR_RANGE;
                    goto cleanup;
                }

                offsetvalue += (size_t)funcptrlocation - ((size_t)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4 + 4));
                DEBUG_PRINT("\t\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, &offsetvalue, sizeof(uint32_t));
            }
            else if (coff_reloc_ptr->Type == IMAGE_REL_AMD64_REL32_5)
            {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\t\tReadin offset value: 0x%X\n", offsetvalue);

                if (llabs((long long)funcptrlocation - (long long)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4 + 5)) > 0x7fffffff)
                {
                    DEBUG_PRINT("Relocations > 2 gigs away, exiting\n");
                    coffloader_set_symbol(symbol_name);
                    retcode = COFFLOADER_ERR_RANGE;
                    goto cleanup;
                }

                offsetvalue += (size_t)funcptrlocation - ((size_t)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4 + 5));
                DEBUG_PRINT("\t\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, &offsetvalue, sizeof(uint32_t));
            }

            else
            {
                DEBUG_PRINT("No code for relocation type: %d\n", coff_reloc_ptr->Type);
            }
#else
            /* This is Type == IMAGE_REL_I386_DIR32 relocation code */
            if (coff_reloc_ptr->Type == IMAGE_REL_I386_DIR32)
            {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\tReadin OffsetValue : 0x%0X\n", offsetvalue);
                offsetvalue = (uint32_t)funcptrlocation + offsetvalue;
                DEBUG_PRINT("\tSetting 0x%p to: 0x%X\n", sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, &offsetvalue, sizeof(uint32_t));
            }
            else if (coff_reloc_ptr->Type == IMAGE_REL_I386_REL32)
            {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\tReadin OffsetValue : 0x%0X\n", offsetvalue);
                offsetvalue += (uint32_t)funcptrlocation - (uint32_t)(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress + 4);
                DEBUG_PRINT("\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_reloc_ptr->VirtualAddress, &offsetvalue, sizeof(uint32_t));
            }
#endif // WIN64 statement close
#endif // WIN32 statement close

            DEBUG_PRINT("\tValueNumber: 0x%X\n", coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].Value);
            DEBUG_PRINT("\tSectionNumber: 0x%X\n", coff_sym_ptr[coff_reloc_ptr->SymbolTableIndex].SectionNumber);
            coff_reloc_ptr += 1;
            DEBUG_PRINT("\n");
        }
        DEBUG_PRINT("\n");
    }

    /* Some debugging code to see what the sections look like in memory */
#if DEBUG
#ifdef _WIN32
    for (tempcounter = 0; tempcounter < coff_header_ptr->NumberOfSections; tempcounter++)
    {
        DEBUG_PRINT("Section: %u\n", tempcounter);
        if (sectionMapping[tempcounter] != NULL)
        {
            DEBUG_PRINT("\t");
            for (counter = 0; counter < sectionSize[tempcounter]; counter++)
            {
                DEBUG_PRINT("%02X ", (uint8_t)(sectionMapping[tempcounter][counter]));
            }
            DEBUG_PRINT("\n");
        }
    }
#endif
#endif

    DEBUG_PRINT("Symbols:\n");
    for (tempcounter = 0; tempcounter < coff_header_ptr->NumberOfSymbols; tempcounter++)
    {
        DEBUG_PRINT("\t%s: Section: %d, Value: 0x%X\n", coff_sym_ptr[tempcounter].first.Name, coff_sym_ptr[tempcounter].SectionNumber, coff_sym_ptr[tempcounter].Value);
        if (strcmp(coff_sym_ptr[tempcounter].first.Name, entryfuncname) == 0)
        {
            DEBUG_PRINT("\t\tFound entry!\n");
#ifdef _WIN32
            /* So for some reason VS 2017 doesn't like this, but char* casting works, so just going to do that */
#ifdef _MSC_VER
            foo = (void(__cdecl *)(char *, unsigned long))(sectionMapping[coff_sym_ptr[tempcounter].SectionNumber - 1] + coff_sym_ptr[tempcounter].Value);
#else
            foo = (void (*)(char *, unsigned long))(sectionMapping[coff_sym_ptr[tempcounter].SectionNumber - 1] + coff_sym_ptr[tempcounter].Value);
#endif
            // sectionMapping[coff_sym_ptr[tempcounter].SectionNumber-1][coff_sym_ptr[tempcounter].Value+7] = '\xcc';
            DEBUG_PRINT("Trying to run: %p\n", foo);
            foo((char *)argumentdata, argumentSize);
#endif
        }
    }
    DEBUG_PRINT("Back\n");

    /* Cleanup the allocated memory */
#ifdef _WIN32
    if (callback != NULL)
    {
        outdata = BeaconGetOutputData(&outdataSize);
        if (outdata != NULL)
        {
            DEBUG_PRINT("[COFFLoader] Calling Go callback at %p\n", callback);
            (*callback)(outdata, outdataSize);
        }
    }
cleanup:
    if (sectionMapping)
    {
        for (tempcounter = 0; tempcounter < coff_header_ptr->NumberOfSections; tempcounter++)
        {
            if (sectionMapping[tempcounter])
            {
                VirtualFree(sectionMapping[tempcounter], 0, MEM_RELEASE);
            }
        }
        free(sectionMapping);
        sectionMapping = NULL;
    }
#ifdef DEBUG
    if (sectionSize)
    {
        free(sectionSize);
        sectionSize = NULL;
    }
#endif
    if (functionMapping)
    {
        VirtualFree(functionMapping, 0, MEM_RELEASE);
    }
    if (trampolineMapping)
    {
        VirtualFree(trampolineMapping, 0, MEM_RELEASE);
    }
#endif
    if (entryfuncname && entryfuncname != functionname)
    {
        free(entryfuncname);
    }

    DEBUG_PRINT("Returning\n");
    return retcode;
}

#ifdef COFF_STANDALONE
int main(int argc, char *argv[])
{
    char *coff_data = NULL;
    unsigned char *arguments = NULL;
    int argumentSize = 0;
#ifdef _WIN32
    char *outdata = NULL;
    int outdataSize = 0;
#endif
    uint32_t filesize = 0;
    int checkcode = 0;
    if (argc < 3)
    {
        printf("ERROR: %s go /path/to/object/file.o (arguments)\n", argv[0]);
        return 1;
    }

    coff_data = (char *)getContents(argv[2], &filesize);
    if (coff_data == NULL)
    {
        return 1;
    }
    printf("Got contents of COFF file\n");
    if (argc >= 4)
    {
        arguments = unhexlify((unsigned char *)argv[3], &argumentSize);
    }
    printf("Running/Parsing the COFF file\n");
    checkcode = RunCOFF(argv[1], (unsigned char *)coff_data, filesize, arguments, argumentSize, NULL);
    if (checkcode == 0)
    {
#ifdef _WIN32
        printf("Ran/parsed the coff\n");
        outdata = BeaconGetOutputData(&outdataSize);
        if (outdata != NULL)
        {

            printf("Outdata Below:\n\n%s\n", outdata);
        }
#endif
    }
    else
    {
        printf("Failed to run/parse the COFF file\n");
    }
    if (coff_data)
    {
        free(coff_data);
    }
    return 0;
}

#endif
