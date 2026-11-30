/**
 * vim: set ts=4 :
 * =============================================================================
 * SourceMod
 * Copyright (C) 2004-2010 AlliedModders LLC.  All rights reserved.
 * =============================================================================
 *
 * This program is free software; you can redistribute it and/or modify it under
 * the terms of the GNU General Public License, version 3.0, as published by the
 * Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
 * FOR A PARTICULAR PURPOSE.  See the GNU General Public License for more
 * details.
 *
 * You should have received a copy of the GNU General Public License along with
 * this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 * As a special exception, AlliedModders LLC gives you permission to link the
 * code of this program (as well as its derivative works) to "Half-Life 2," the
 * "Source Engine," the "SourcePawn JIT," and any Game MODs that run on software
 * by the Valve Corporation.  You must obey the GNU General Public License in
 * all respects for all other code used.  Additionally, AlliedModders LLC grants
 * this exception to all derivative works.  AlliedModders LLC defines further
 * exceptions, found in LICENSE.txt (as of this writing, version JULY-31-2007),
 * or <http://www.sourcemod.net/license.php>.
 *
 * detourhelpers.h — адаптация для SourceMod 1.9 - 1.13 (один исходник
 * на все версии), работает вместе с модифицированным asm-модулем
 */

#ifndef _INCLUDE_SOURCEMOD_DETOURHELPERS_H_
#define _INCLUDE_SOURCEMOD_DETOURHELPERS_H_

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <asm/asm.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>

#ifndef PAGE_EXECUTE_READWRITE
#define PAGE_EXECUTE_READWRITE PROT_READ | PROT_WRITE | PROT_EXEC
#endif
#endif

struct patch_t
{
	patch_t()
	{
		patch[0] = 0;
		bytes = 0;
	}
	unsigned char patch[32];
	size_t bytes;
};

inline void ProtectMemory(void *addr, int length, int prot)
{
#if defined(_WIN32)
	DWORD old_prot;

	if (!VirtualProtect(addr, (size_t)length, prot, &old_prot))
	{
		fprintf(stderr, "CDetour: VirtualProtect failed (%lu)\n",
				(unsigned long)GetLastError());
	}

#else
	long page = sysconf(_SC_PAGESIZE);

	if (page <= 0)
	{
		page = 4096;
	}

	intptr_t start = (intptr_t)addr & ~(page - 1);
	intptr_t end = (((intptr_t)addr + length - 1) & ~(page - 1)) + page;

	if (mprotect((void *)start, (size_t)(end - start), prot) == -1)
	{
		fprintf(stderr, "CDetour: mprotect failed: %s\n", strerror(errno));
	}

#endif
}

inline void SetMemPatchable(void *address, size_t size)
{
	ProtectMemory(address, (int)size, PAGE_EXECUTE_READWRITE);
}

inline void PatchRelJump32(unsigned char *target, void *callback)
{
	SetMemPatchable(target, 5);

	target[0] = 0xE9;
	*(int32_t *)(&target[1]) = (int32_t)((unsigned char *)callback - (target + 5));
}

inline void PatchAbsJump64(unsigned char *target, void *callback)
{
	int i = 0;

	SetMemPatchable(target, 14);

	target[i++] = 0x68;
	*(int32_t *)(&target[i]) = (int32_t)(int64_t)callback;
	i += 4;
	{
		int32_t low32 = (int32_t)(int64_t)callback;
		int32_t wantHi = (int32_t)((int64_t)callback >> 32);
		int32_t pushHi = (low32 < 0) ? -1 : 0;

		if (wantHi != pushHi)
		{
			target[i++] = 0xC7; /* mov dword [rsp+4], imm32 (/0) */
			target[i++] = 0x44; /* modrm: mod=01, reg=0, rm=100 */
			target[i++] = 0x24; /* sib: base=esp, index=noscale */
			target[i++] = 0x04; /* disp8 */
			*(int32_t *)(&target[i]) = wantHi;
			i += 4;
		}
	}
	target[i] = 0xC3; /* ret */
}

inline void DoGatePatch(unsigned char *target, void *callback)
{
#if !HX_ASM_I386
	int64_t diff = (int64_t)((intptr_t)callback) - ((intptr_t)target + 5);
	int32_t upperBits = (int32_t)(diff >> 32);

	if (upperBits == 0 || upperBits == -1)
	{
		PatchRelJump32(target, callback);
	}
	else
	{
		PatchAbsJump64(target, callback);
	}

#else

	SetMemPatchable(target, 6);

	target[0] = 0xFF; /* JMP */
	target[1] = 0x25; /* MEM32 */
	*(uint32_t *)(&target[2]) = (uint32_t)(uintptr_t)callback;
#endif
}

inline void ApplyPatch(void *address, int offset, const patch_t *patch, patch_t *restore)
{
	unsigned char *addr = (unsigned char *)address + offset;

	SetMemPatchable(addr, patch->bytes);

	if (restore)
	{
		for (size_t i = 0; i < patch->bytes; i++)
		{
			restore->patch[i] = addr[i];
		}

		restore->bytes = patch->bytes;
	}

	for (size_t i = 0; i < patch->bytes; i++)
	{
		addr[i] = patch->patch[i];
	}
}

#endif
