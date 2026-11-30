// SPDX-License-Identifier: GPL-3.0-only
#if defined(_M_IX86)
#error "32-bit x86 target not supported (need x64)"
#endif

#if defined(__i386__)
#error "32-bit x86 target not supported (need x64)"
#endif

#if defined(__i386)
#error "32-bit x86 target not supported (need x64)"
#endif

#if defined(__x86_64__)
#elif defined(__amd64__)
#elif defined(_M_X64)
#else
#error "need x64 target (gcc/clang -m64, or MSVC x64)"
#endif

#include "asm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

void check_thunks(unsigned char *dest, unsigned char *pc)
{
	(void)dest;
	(void)pc;
}

int copy_bytes(unsigned char *func, unsigned char *dest, int required_len)
{
	const unsigned char *funcStart = func;
	int bytecount = 0;

	while (bytecount < required_len && *func != 0xCC)
	{
		int operandSize = 4;
		int addressSize = 8;
		int FPU = 0;
		int twoByte = 0;
		int threeByteMap = 0;
		int vexMap = 0;
		int rexW = 0;
		unsigned char opcode = 0x90;
		unsigned char modRM = 0xFF;
		unsigned char sib = 0;
		int sibPresent = 0;
		int ripRel = 0;
		unsigned char *ripPatch = NULL;
		int32_t ripOldRel = 0;

		while (*func == 0xF0 ||
			   *func == 0xF2 ||
			   *func == 0xF3 ||
			   *func == 0x26 ||
			   *func == 0x2E ||
			   *func == 0x36 ||
			   *func == 0x3E ||
			   (*func & 0xFC) == 0x64 ||
			   (*func & 0xF8) == 0xD8 ||
			   (*func & 0xF0) == 0x40)
		{
			if ((*func & 0xF0) == 0x40)
			{
				rexW = (*func & 0x08) != 0;
			}
			else
			{
				rexW = 0;

				if (*func == 0x66)
				{
					operandSize = 2;
				}
				else if (*func == 0x67)
				{
					addressSize = 4;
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

		if (rexW)
		{
			operandSize = 8;
		}

		if (!FPU && (*func == 0xC4 || *func == 0xC5 || *func == 0x62))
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
				ripRel = 1;
				ripPatch = dest;
				memcpy(&ripOldRel, func, sizeof(ripOldRel));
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
			int moffsSize = addressSize;

			if (dest)
			{
				memcpy(dest, func, (size_t)moffsSize);
				dest += moffsSize;
			}

			func += moffsSize;
			bytecount += moffsSize;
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
							int64_t fixed = (int64_t)rel8 + (int64_t)(func - dest);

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
			else if ((opcode & 0xFE) == 0xE8)
			{
				if (dest)
				{
					int32_t oldRel;
					int32_t rel32;
					int64_t newRel;
					memcpy(&oldRel, func, sizeof(oldRel));
					newRel = (int64_t)((func + oldRel) - dest);

					if (newRel < INT32_MIN || newRel > INT32_MAX)
					{
						return -1;
					}

					rel32 = (int32_t)newRel;
					memcpy(dest, &rel32, sizeof(rel32));
					dest += 4;
				}

				func += 4;
				bytecount += 4;
			}
			else if ((opcode & 0xFC) == 0x80 ||
					 (opcode & 0xC7) == 0x05 ||
					 (opcode & 0xF8) == 0xB8 ||
					 (opcode & 0xFE) == 0x68 ||
					 (opcode & 0xEE) == 0xA8 ||
					 opcode == 0xC7 ||
					 (opcode == 0xF7 && (modRM & 0x30) == 0x00))
			{
				int immSize = operandSize;

				if (immSize == 8 && (opcode & 0xF8) != 0xB8)
				{
					immSize = 4;
				}

				if (dest)
				{
					memcpy(dest, func, (size_t)immSize);
					dest += immSize;
				}

				func += immSize;
				bytecount += immSize;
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
					int32_t oldRel;
					int32_t rel32;
					int64_t newRel;
					memcpy(&oldRel, func, sizeof(oldRel));
					newRel = (int64_t)((func + oldRel) - dest);

					if (newRel < INT32_MIN || newRel > INT32_MAX)
					{
						return -1;
					}

					rel32 = (int32_t)newRel;
					memcpy(dest, &rel32, sizeof(rel32));
					dest += 4;
				}

				func += 4;
				bytecount += 4;
			}
		}

		if (ripRel && dest)
		{
			int64_t newRel = (int64_t)ripOldRel + (int64_t)(func - dest);
			int32_t rel32;

			if (newRel < INT32_MIN || newRel > INT32_MAX)
			{
				return -1;
			}

			rel32 = (int32_t)newRel;
			memcpy(ripPatch, &rel32, sizeof(rel32));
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
		fwrite("asm_x64: inject_jmp target out of rel32 range, use inject_jmp_abs\n",
			   sizeof(char),
			   sizeof("asm_x64: inject_jmp target out of rel32 range, use inject_jmp_abs\n") - 1,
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
	uint64_t target = (uint64_t)(uintptr_t)dest;

	dst_src[0] = OP_PREFIX;
	dst_src[1] = OP_JMP_SEG;
	memset(dst_src + 2, 0, 4);
	memcpy(dst_src + OP_JMP_SEG_SIZE, &target, sizeof(target));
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
		int32_t disp32;
		uint64_t target;
		memcpy(&disp32, addr + 2, sizeof(disp32));
		memcpy(&target, addr + OP_JMP_SEG_SIZE + disp32, sizeof(target));

		return (void *)(uintptr_t)target;
	}

	else if (addr[0] == 0x48 && addr[1] == OP_PREFIX && addr[2] == OP_JMP_SEG)
	{
		int32_t disp32;
		uint64_t target;
		memcpy(&disp32, addr + 3, sizeof(disp32));
		memcpy(&target, addr + 1 + OP_JMP_SEG_SIZE + disp32, sizeof(target));

		return (void *)(uintptr_t)target;
	}

	else if (addr[0] == OP_JMP)
	{
		int32_t rel32;
		memcpy(&rel32, addr + 1, sizeof(rel32));
		addr = &addr[OP_JMP_SIZE] + rel32;
		return addr;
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
