// SPDX-License-Identifier: GPL-3.0-only
#if defined(_WIN64)
#error "64-bit target not supported (need i386)"
#endif

#if defined(__x86_64__)
#error "64-bit target not supported (need i386)"
#endif

#if defined(__amd64__)
#error "64-bit target not supported (need i386)"
#endif

#if defined(_M_X64)
#error "64-bit target not supported (need i386)"
#endif

#if defined(__aarch64__)
#error "64-bit ARM target not supported (need i386)"
#endif

#if defined(_M_ARM64)
#error "64-bit ARM target not supported (need i386)"
#endif

#if defined(__i386__)
#elif defined(__i386)
#elif defined(_M_IX86)
#else
#error "need i386 target (clang -m32)"
#endif

#include "asm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#if !defined(_WIN32)
#define IA32_MOV_REG_IMM 0xB8
#define HX_THUNK_MAX_DELTA 0x10000000
#endif

void check_thunks(unsigned char *dest, unsigned char *pc)
{
#if !defined(_WIN32)
	unsigned char *writeaddr = dest - 4;
	int32_t calloffset;
	uint32_t imm32;
	unsigned char *calladdr;
	unsigned char modRM;
	int reg;
	int64_t oldRel;

	memcpy(&calloffset, writeaddr, sizeof(calloffset));
	calladdr = dest + calloffset;
	oldRel = (int64_t)calloffset + (int64_t)(dest - pc);

	if (oldRel < -HX_THUNK_MAX_DELTA || oldRel > HX_THUNK_MAX_DELTA)
	{
		return;
	}

	modRM = *(calladdr + 1);

	if (*calladdr == 0x8B && (modRM & 0xC7) == 0x04 &&
		*(calladdr + 2) == 0x24 && *(calladdr + 3) == 0xC3)
	{
		reg = modRM >> 3;

		if (reg == 4)
		{

#ifndef NDEBUG
			fwrite("asm: unexpected PIC thunk register\n", sizeof(char), sizeof("asm: unexpected PIC thunk register\n") - 1, stderr);
			abort();
#endif
		}
		else
		{
			writeaddr--;
			*writeaddr = (unsigned char)(IA32_MOV_REG_IMM + reg);
			imm32 = (uint32_t)(uintptr_t)pc;
			memcpy(writeaddr + 1, &imm32, sizeof(imm32));
		}
	}

#else
	(void)dest;
	(void)pc;
#endif
}

int copy_bytes(unsigned char *func, unsigned char *dest, int required_len)
{
	const unsigned char *funcStart = func;
	int bytecount = 0;

	while (bytecount < required_len && *func != 0xCC)
	{
		int operandSize = 4;
		int addressSize = 4;
		int FPU = 0;
		int twoByte = 0;
		int threeByteMap = 0;
		int vexMap = 0;
		unsigned char opcode = 0x90;
		unsigned char modRM = 0xFF;
		unsigned char sib = 0;
		int sibPresent = 0;

		while (*func == 0xF0 ||
			   *func == 0xF2 ||
			   *func == 0xF3 ||
			   *func == 0x26 ||
			   *func == 0x2E ||
			   *func == 0x36 ||
			   *func == 0x3E ||
			   (*func & 0xFC) == 0x64 ||
			   (*func & 0xF8) == 0xD8)
		{
			if (*func == 0x66)
			{
				operandSize = 2;
			}
			else if (*func == 0x67)
			{
				addressSize = 2;
			}
			else if ((*func & 0xF8) == 0xD8)
			{
				FPU = *func;

				if (dest)
				{
					*dest++ = *func++;
				}
				else
				{
					func++;
				}

				bytecount++;
				break;
			}

			if (dest)
			{
				*dest++ = *func++;
			}
			else
			{
				func++;
			}

			bytecount++;
		}

		if (!FPU && (*func == 0xC4 || *func == 0xC5 || *func == 0x62) &&
			(func[1] & 0xC0) == 0xC0)
		{
			if (*func == 0x62)
			{
				unsigned char evex1;

				if (dest)
				{
					*dest++ = *func++;
				}
				else
				{
					func++;
				}

				evex1 = *func++;

				if (dest)
				{
					*dest++ = evex1;
					memcpy(dest, func, 2);
					dest += 2;
				}

				func += 2;

				vexMap = evex1 & 0x07;

				if (vexMap == 0)
				{
					vexMap = 1;
				}

				bytecount += 4;
			}
			else if (*func == 0xC4)
			{
				unsigned char vex2;

				if (dest)
				{
					*dest++ = *func++;
				}
				else
				{
					func++;
				}

				vex2 = *func++;

				if (dest)
				{
					*dest++ = vex2;
				}

				vexMap = vex2 & 0x1F;

				if (vexMap == 0)
				{
					vexMap = 1;
				}

				if (dest)
				{
					*dest++ = *func++;
				}
				else
				{
					func++;
				}

				bytecount += 3;
			}
			else
			{
				if (dest)
				{
					*dest++ = *func++;
				}
				else
				{
					func++;
				}

				if (dest)
				{
					*dest++ = *func++;
				}
				else
				{
					func++;
				}

				vexMap = 1;
				bytecount += 2;
			}

			opcode = *func++;

			if (dest)
			{
				*dest++ = opcode;
			}

			bytecount++;

			if (vexMap != 1 || opcode != 0x77)
			{
				modRM = *func++;

				if (dest)
				{
					*dest++ = modRM;
				}

				bytecount++;
			}
		}
		else
		{
			if (!FPU && *func == 0x0F)
			{
				twoByte = 1;

				if (dest)
				{
					*dest++ = *func++;
				}
				else
				{
					func++;
				}

				bytecount++;
			}

			opcode = *func++;

			if (dest)
			{
				*dest++ = opcode;
			}

			bytecount++;

			if (twoByte && (opcode == 0x38 || opcode == 0x3A))
			{
				threeByteMap = opcode;
				opcode = *func++;

				if (dest)
				{
					*dest++ = opcode;
				}

				bytecount++;

				modRM = *func++;

				if (dest)
				{
					*dest++ = modRM;
				}

				bytecount++;
			}
			else if (!twoByte)
			{
				if (FPU)
				{
					if ((opcode & 0xC0) != 0xC0)
					{
						modRM = opcode;
					}
				}
				else if ((opcode & 0xC4) == 0x00 ||
						 ((opcode & 0xF4) == 0x60 && ((opcode & 0x0A) == 0x02 || (opcode & 0x09) == 0x09)) ||
						 (opcode & 0xF0) == 0x80 ||
						 ((opcode & 0xF8) == 0xC0 && (opcode & 0x0E) != 0x02) ||
						 (opcode & 0xFC) == 0xD0 ||
						 (opcode & 0xF6) == 0xF6)
				{
					modRM = *func++;

					if (dest)
					{
						*dest++ = modRM;
					}

					bytecount++;
				}
			}
			else
			{
				if (((opcode & 0xF0) == 0x00 && (opcode & 0x0F) >= 0x04 && (opcode & 0x0D) != 0x0D) ||
					(opcode & 0xF0) == 0x30 ||
					opcode == 0x77 ||
					(opcode & 0xF0) == 0x80 ||
					((opcode & 0xF0) == 0xA0 && (opcode & 0x07) <= 0x02) ||
					(opcode & 0xF8) == 0xC8)
				{
					// No mod R/M byte
				}
				else
				{
					modRM = *func++;

					if (dest)
					{
						*dest++ = modRM;
					}

					bytecount++;
				}
			}
		}

		if (addressSize == 2)
		{
			if ((modRM & 0xC0) == 0x80)
			{
				if (dest)
				{
					memcpy(dest, func, 2);
					dest += 2;
				}

				func += 2;
				bytecount += 2;
			}
			else if ((modRM & 0xC7) == 0x06)
			{
				if (dest)
				{
					memcpy(dest, func, 2);
					dest += 2;
				}

				func += 2;
				bytecount += 2;
			}
			else if ((modRM & 0xC0) == 0x40)
			{
				if (dest)
				{
					*dest++ = *func++;
				}
				else
				{
					func++;
				}

				bytecount++;
			}
		}
		else
		{
			if ((modRM & 0x07) == 0x04 &&
				(modRM & 0xC0) != 0xC0)
			{
				sib = *func++;
				sibPresent = 1;

				if (dest)
				{
					*dest++ = sib;
				}

				bytecount++;
			}

			if ((modRM & 0xC7) == 0x05)
			{
				if (dest)
				{
					memcpy(dest, func, 4);
					dest += 4;
				}

				func += 4;
				bytecount += 4;
			}

			if (sibPresent && (modRM & 0xC0) == 0x00 && (sib & 0x07) == 0x05)
			{
				if (dest)
				{
					memcpy(dest, func, 4);
					dest += 4;
				}

				func += 4;
				bytecount += 4;
			}

			if ((modRM & 0xC0) == 0x40)
			{
				if (dest)
				{
					*dest++ = *func++;
				}
				else
				{
					func++;
				}

				bytecount++;
			}

			if ((modRM & 0xC0) == 0x80)
			{
				if (dest)
				{
					memcpy(dest, func, 4);
					dest += 4;
				}

				func += 4;
				bytecount += 4;
			}
		}

		if (threeByteMap != 0)
		{
			if (threeByteMap == 0x3A)
			{
				if (dest)
				{
					*dest++ = *func++;
				}
				else
				{
					func++;
				}

				bytecount++;
			}
		}
		else if (vexMap != 0)
		{
			if (vexMap == 3 ||
				(vexMap == 1 && ((opcode & 0xFC) == 0x70 ||
								 opcode == 0xC2 || opcode == 0xC4 ||
								 opcode == 0xC5 || opcode == 0xC6)))
			{
				if (dest)
				{
					*dest++ = *func++;
				}
				else
				{
					func++;
				}

				bytecount++;
			}
		}
		else if (FPU)
		{
			// Can't have immediate operand
		}
		else if (!twoByte && (opcode & 0xFC) == 0xA0)
		{
			if (dest)
			{
				memcpy(dest, func, (size_t)addressSize);
				dest += addressSize;
			}

			func += addressSize;
			bytecount += addressSize;
		}
		else if (!twoByte)
		{
			if ((opcode & 0xC7) == 0x04 ||
				(opcode & 0xFE) == 0x6A ||
				(opcode & 0xF0) == 0x70 ||
				opcode == 0x80 ||
				opcode == 0x82 ||
				opcode == 0x83 ||
				opcode == 0xA8 ||
				(opcode & 0xF8) == 0xB0 ||
				(opcode & 0xFE) == 0xC0 ||
				opcode == 0xC6 ||
				opcode == 0xCD ||
				(opcode & 0xFE) == 0xD4 ||
				(opcode & 0xF8) == 0xE0 ||
				opcode == 0xEB ||
				(opcode == 0xF6 && (modRM & 0x30) == 0x00))
			{
				if ((opcode & 0xF0) == 0x70 || (opcode & 0xFC) == 0xE0 || opcode == 0xEB)
				{
					int8_t rel8;
					memcpy(&rel8, func, sizeof(rel8));

					if (dest)
					{
						const unsigned char *target = func + 1 + rel8;

						if (target >= funcStart && target < funcStart + required_len)
						{
							*dest = (unsigned char)rel8;
						}
						else
						{
							int32_t fixed = (int32_t)rel8 + (int32_t)(func - dest);

							if (fixed < -128 || fixed > 127)
							{
								return -1;
							}

							*dest = (unsigned char)(int8_t)fixed;
						}

						++dest;
					}

					func++;
					bytecount++;
				}
				else
				{
					if (dest)
					{
						*dest++ = *func++;
					}
					else
					{
						func++;
					}

					bytecount++;
				}
			}
			else if (opcode == 0xC8)
			{
				if (dest)
				{
					memcpy(dest, func, 3);
					dest += 3;
				}

				func += 3;
				bytecount += 3;
			}
			else if ((opcode & 0xF7) == 0xC2)
			{
				if (dest)
				{
					memcpy(dest, func, 2);
					dest += 2;
				}

				func += 2;
				bytecount += 2;
			}
			else if (opcode == 0x9A || opcode == 0xEA)
			{
				int farSize = operandSize + 2;

				if (dest)
				{
					memcpy(dest, func, (size_t)farSize);
					dest += farSize;
				}

				func += farSize;
				bytecount += farSize;
			}
			else if ((opcode & 0xFC) == 0x80 ||
					 (opcode & 0xC7) == 0x05 ||
					 (opcode & 0xF8) == 0xB8 ||
					 (opcode & 0xFE) == 0xE8 ||
					 (opcode & 0xFE) == 0x68 ||
					 (opcode & 0xEE) == 0xA8 ||
					 opcode == 0xC7 ||
					 (opcode == 0xF7 && (modRM & 0x30) == 0x00))
			{
				if (dest)
				{
					if ((opcode & 0xFE) == 0xE8)
					{
						if (operandSize == 4)
						{
							int32_t oldRel;
							int32_t newRel;
							memcpy(&oldRel, func, sizeof(oldRel));
							newRel = (int32_t)((func + oldRel) - dest);
							memcpy(dest, &newRel, sizeof(newRel));

							if (opcode == 0xE8)
							{
								check_thunks(dest + 4, func + 4);
							}
						}
						else
						{
							int16_t oldRel;
							int32_t newRel32;
							int16_t newRel;
							memcpy(&oldRel, func, sizeof(oldRel));
							newRel32 = (int32_t)((func + oldRel) - dest);

							if (newRel32 < INT16_MIN || newRel32 > INT16_MAX)
							{
								return -1;
							}

							newRel = (int16_t)newRel32;
							memcpy(dest, &newRel, sizeof(newRel));
						}
					}
					else
					{
						memcpy(dest, func, (size_t)operandSize);
					}

					dest += operandSize;
				}

				func += operandSize;
				bytecount += operandSize;
			}
		}
		else
		{
			if (opcode == 0xBA ||
				opcode == 0x0F ||
				(opcode & 0xFC) == 0x70 ||
				(opcode & 0xF7) == 0xA4 ||
				opcode == 0xC2 ||
				opcode == 0xC4 ||
				opcode == 0xC5 ||
				opcode == 0xC6)
			{
				if (dest)
				{
					*dest++ = *func++;
				}
				else
				{
					func++;
				}

				bytecount++;
			}
			else if ((opcode & 0xF0) == 0x80)
			{
				if (dest)
				{
					if (operandSize == 4)
					{
						int32_t oldRel;
						int32_t newRel;
						memcpy(&oldRel, func, sizeof(oldRel));
						newRel = (int32_t)((func + oldRel) - dest);
						memcpy(dest, &newRel, sizeof(newRel));
					}
					else
					{
						int16_t oldRel;
						int32_t newRel32;
						int16_t newRel;
						memcpy(&oldRel, func, sizeof(oldRel));
						newRel32 = (int32_t)((func + oldRel) - dest);

						if (newRel32 < INT16_MIN || newRel32 > INT16_MAX)
						{
							return -1;
						}

						newRel = (int16_t)newRel32;
						memcpy(dest, &newRel, sizeof(newRel));
					}

					dest += operandSize;
				}

				func += operandSize;
				bytecount += operandSize;
			}
		}
	}

	return bytecount;
}

int inject_jmp(void *src, void *dest)
{
	unsigned char *dst_src = (unsigned char *)src;
	int64_t delta = (int64_t)(intptr_t)dest -
					((int64_t)(intptr_t)dst_src + OP_JMP_SIZE);
	int32_t rel;

	if (delta < INT32_MIN || delta > INT32_MAX)
	{
#ifndef NDEBUG
		fwrite("asm: inject_jmp target out of rel32 range, use inject_jmp_abs\n",
			   sizeof(char),
			   sizeof("asm: inject_jmp target out of rel32 range, use inject_jmp_abs\n") - 1,
			   stderr);
#endif
		return -1;
	}

	rel = (int32_t)delta;
	*(unsigned char *)dst_src = OP_JMP;
	memcpy(dst_src + 1, &rel, sizeof(rel));
	return 0;
}

void inject_jmp_abs(void *src, void *dest)
{
	unsigned char *dst_src = (unsigned char *)src;
	uint32_t target = (uint32_t)(uintptr_t)dest;

	dst_src[0] = 0x68;
	memcpy(dst_src + 1, &target, sizeof(target));
	dst_src[5] = 0xC3;
}

void fill_nop(void *src, unsigned int len)
{
	unsigned char *src2 = (unsigned char *)src;

	while (len)
	{
		*src2++ = OP_NOP;
		--len;
	}
}

void *eval_jump(void *src)
{
	unsigned char *addr = (unsigned char *)src;

	if (!addr)
	{
		return 0;
	}

	if (addr[0] == OP_PREFIX && addr[1] == OP_JMP_SEG)
	{
		uint32_t gotAddr;
		uint32_t target;
		memcpy(&gotAddr, addr + 2, sizeof(gotAddr));
		memcpy(&target, (unsigned char *)(uintptr_t)gotAddr, sizeof(target));
		return (void *)(uintptr_t)target;
	}

	else if (addr[0] == OP_JMP_BYTE)
	{
		int8_t rel8;
		memcpy(&rel8, addr + 1, sizeof(rel8));
		addr = &addr[OP_JMP_BYTE_SIZE] + rel8;

		if (addr[0] == OP_JMP)
		{
			int32_t rel32;
			memcpy(&rel32, addr + 1, sizeof(rel32));
			addr = &addr[OP_JMP_SIZE] + rel32;
		}

		return addr;
	}

	/*
	//32bit offset
	else if (addr[0] == OP_JMP) {
		addr = &addr[OP_JMP_SIZE] + *(int*)&addr[1];
	}
	*/

	return addr;
}

/*
from ms detours package
static bool detour_is_imported(PBYTE pbCode, PBYTE pbAddress)
{
	MEMORY_BASIC_INFORMATION mbi;
	VirtualQuery((PVOID)pbCode, &mbi, sizeof(mbi));
	__try {
		PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)mbi.AllocationBase;
		if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
			return false;
		}

		PIMAGE_NT_HEADERS pNtHeader = (PIMAGE_NT_HEADERS)((PBYTE)pDosHeader +
														  pDosHeader->e_lfanew);
		if (pNtHeader->Signature != IMAGE_NT_SIGNATURE) {
			return false;
		}

		if (pbAddress >= ((PBYTE)pDosHeader +
						  pNtHeader->OptionalHeader
						  .DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress) &&
			pbAddress < ((PBYTE)pDosHeader +
						 pNtHeader->OptionalHeader
						 .DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress +
						 pNtHeader->OptionalHeader
						 .DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size)) {
			return true;
		}
		return false;
	}
	__except(EXCEPTION_EXECUTE_HANDLER) {
		return false;
	}
}
*/