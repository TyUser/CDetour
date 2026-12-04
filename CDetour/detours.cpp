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
 * detours.cpp — адаптация для SourceMod 1.9 - 1.13 (один исходник на
 * все версии) на модифицированном asm-модуле (asm_v2).
 */

#include "detours.h"
#include <asm/asm.h>

ISourcePawnEngine *CDetourManager::spengine = NULL;
IGameConfig *CDetourManager::gameconf = NULL;

void CDetourManager::Init(ISourcePawnEngine *spengine, IGameConfig *gameconf)
{
	CDetourManager::spengine = spengine;
	CDetourManager::gameconf = gameconf;
}

CDetour *CDetourManager::CreateDetour(void *callbackfunction, void **trampoline, const char *signame)
{
	CDetour *detour = new CDetour(callbackfunction, trampoline, signame);

	if (detour)
	{
		if (!detour->Init(spengine, gameconf))
		{
			delete detour;
			return NULL;
		}

		return detour;
	}

	return NULL;
}

CDetour *CDetourManager::CreateDetour(void *callbackfunction, void **trampoline, void *pAddress)
{
	CDetour *detour = new CDetour(callbackfunction, trampoline, pAddress);

	if (detour)
	{
		if (!detour->Init(spengine, gameconf))
		{
			delete detour;
			return NULL;
		}

		return detour;
	}

	return NULL;
}

CDetour::CDetour(void *callbackfunction, void **trampoline, const char *signame)
{
	enabled = false;
	detoured = false;
	detour_address = NULL;
	detour_trampoline = NULL;
	this->signame = signame;
	this->detour_callback = callbackfunction;
	spengine = NULL;
	gameconf = NULL;
	this->trampoline = trampoline;
}

CDetour::CDetour(void *callbackfunction, void **trampoline, void *pAddress)
{
	enabled = false;
	detoured = false;
	detour_address = pAddress;
	detour_trampoline = NULL;
	this->signame = NULL;
	this->detour_callback = callbackfunction;
	spengine = NULL;
	gameconf = NULL;
	this->trampoline = trampoline;
}

bool CDetour::Init(ISourcePawnEngine *spengine, IGameConfig *gameconf)
{
	this->spengine = spengine;
	this->gameconf = gameconf;

	if (!CreateDetour())
	{
		enabled = false;
		return enabled;
	}

	enabled = true;

	return enabled;
}

void CDetour::Destroy()
{
	DeleteDetour();
	delete this;
}

bool CDetour::IsEnabled()
{
	return enabled;
}

static size_t GetGatePatchSize(void *detour_address, void *detour_callback)
{
#if !HX_ASM_I386
	int64_t diff = (int64_t)(intptr_t)detour_callback -
				   ((int64_t)(intptr_t)detour_address + 5);
	int32_t upperBits = (int32_t)(diff >> 32);

	return (upperBits == 0 || upperBits == -1) ? 5 : 14;
#else
	(void)detour_address;
	(void)detour_callback;
	return 5;
#endif
}

bool CDetour::CreateDetour()
{
	if (signame)
	{
		if (!gameconf->GetMemSig(signame, &detour_address) || !detour_address)
		{
			g_pSM->LogError(myself, "Could not locate %s - Disabling detour", signame);
			return false;
		}
	}

	if (!detour_address)
	{
		g_pSM->LogError(myself, "Invalid detour address passed - Disabling detour to prevent crashes");
		return false;
	}

	size_t gateSize = GetGatePatchSize(detour_address, detour_callback);
	size_t required = (gateSize > (size_t)(OP_JMP_SIZE + 1))
						  ? gateSize
						  : (size_t)(OP_JMP_SIZE + 1);

	int len = copy_bytes((unsigned char *)detour_address, NULL, (int)required);

	if (len <= 0)
	{
		g_pSM->LogError(myself,
						"copy_bytes failed for %s (code %d) - Disabling detour",
						signame ? signame : "direct address", len);
		return false;
	}

	if (len < (int)gateSize)
	{
		g_pSM->LogError(myself,
						"Not enough bytes to hook %s (%d copied, %d needed) - "
						"Disabling detour to prevent crashes",
						signame ? signame : "direct address",
						len, (int)gateSize);
		return false;
	}

	detour_restore.bytes = (size_t)len;

	for (size_t i = 0; i < detour_restore.bytes; i++)
	{
		detour_restore.patch[i] = ((unsigned char *)detour_address)[i];
	}

	size_t CodeSize = detour_restore.bytes + OP_JMP_ABS_SIZE;

	detour_trampoline = spengine->AllocatePageMemory(CodeSize);

	if (!detour_trampoline)
	{
		g_pSM->LogError(myself, "AllocatePageMemory failed - Disabling detour to prevent crashes");
		return false;
	}

	spengine->SetReadWrite(detour_trampoline);

	unsigned char *out = (unsigned char *)detour_trampoline;

	if (copy_bytes((unsigned char *)detour_address, out, (int)required) != len)
	{
		spengine->FreePageMemory(detour_trampoline);
		detour_trampoline = NULL;
		g_pSM->LogError(myself, "copy_bytes mismatch - Disabling detour to prevent crashes");
		return false;
	}

	unsigned char *retSlot = out + detour_restore.bytes;
	unsigned char *retTarget = (unsigned char *)detour_address + detour_restore.bytes;

	if (inject_jmp(retSlot, retTarget) == -1)
	{
		inject_jmp_abs(retSlot, retTarget);
	}

	spengine->SetReadExecute(detour_trampoline);

	*trampoline = detour_trampoline;

	return true;
}

void CDetour::DeleteDetour()
{
	if (detoured)
	{
		DisableDetour();
	}

	if (detour_trampoline)
	{
		spengine->FreePageMemory(detour_trampoline);
		detour_trampoline = NULL;
	}
}

void CDetour::EnableDetour()
{
	if (!detoured)
	{
		DoGatePatch((unsigned char *)detour_address, detour_callback);
		detoured = true;
	}
}

void CDetour::DisableDetour()
{
	if (detoured)
	{
		ApplyPatch(detour_address, 0, &detour_restore, NULL);
		detoured = false;
	}
}
