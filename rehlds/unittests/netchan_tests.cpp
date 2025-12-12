#include "precompiled.h"
#include "rehlds_tests_shared.h"
#include "cppunitlite/TestHarness.h"

extern cvar_t sv_net_incoming_decompression;

static void FillTestNetAdr(netadr_t &adr)
{
	Q_memset(&adr, 0, sizeof(adr));
	adr.type = NA_IP;
	adr.ip[0] = 127;
	adr.ip[1] = 0;
	adr.ip[2] = 0;
	adr.ip[3] = 1;
	adr.port = 27015;
}

TEST(Netchan_CopyNormalFragments_NoHostClient_DoesNotCrash, Security, 1000)
{
	EngineInitializer initializer;

	float oldDecompression = sv_net_incoming_decompression.value;
	client_t *oldHostClient = host_client;
	server_static_t oldPsvs = g_psvs;

	client_t clients[MAX_CLIENTS];
	Q_memset(clients, 0, sizeof(clients));

	g_psvs.clients = clients;
	g_psvs.maxclients = 1;

	Q_strncpy(clients[0].name, "test", sizeof(clients[0].name) - 1);
	clients[0].name[sizeof(clients[0].name) - 1] = 0;
	clients[0].m_sendrescount = 0;

	host_client = nullptr;
	sv_net_incoming_decompression.value = 0.0f;

	byte localNetBuf[1024];
	net_message.buffername = "net_message";
	net_message.data = localNetBuf;
	net_message.maxsize = sizeof(localNetBuf);
	net_message.cursize = 0;
	net_message.flags = 0;

	netchan_t chan;
	Q_memset(&chan, 0, sizeof(chan));
	chan.player_slot = 1;
	FillTestNetAdr(chan.remote_address);

	fragbuf_t *frag = (fragbuf_t *)Mem_ZeroMalloc(sizeof(*frag));
	frag->frag_message.buffername = "frag_message";
	frag->frag_message.data = frag->frag_message_buf;
	frag->frag_message.maxsize = sizeof(frag->frag_message_buf);
	frag->frag_message.cursize = 4;
	frag->frag_message.flags = 0;

	frag->frag_message_buf[0] = 'B';
	frag->frag_message_buf[1] = 'Z';
	frag->frag_message_buf[2] = '2';
	frag->frag_message_buf[3] = '\0';

	chan.incomingready[FRAG_NORMAL_STREAM] = TRUE;
	chan.incomingbufs[FRAG_NORMAL_STREAM] = frag;

	qboolean ok = Netchan_CopyNormalFragments(&chan);
	CHECK("expected Netchan_CopyNormalFragments to return FALSE", ok == FALSE);

	sv_net_incoming_decompression.value = oldDecompression;
	host_client = oldHostClient;
	g_psvs = oldPsvs;
}

TEST(Netchan_CopyFileFragments_NoHostClient_DoesNotCrash, Security, 1001)
{
	EngineInitializer initializer;

	float oldDecompression = sv_net_incoming_decompression.value;
	client_t *oldHostClient = host_client;
	server_static_t oldPsvs = g_psvs;

	client_t clients[MAX_CLIENTS];
	Q_memset(clients, 0, sizeof(clients));

	g_psvs.clients = clients;
	g_psvs.maxclients = 1;

	Q_strncpy(clients[0].name, "test", sizeof(clients[0].name) - 1);
	clients[0].name[sizeof(clients[0].name) - 1] = 0;
	clients[0].m_sendrescount = 0;
	clients[0].uploaddoneregistering = FALSE;

	host_client = nullptr;
	sv_net_incoming_decompression.value = 0.0f;

	byte localNetBuf[1024];
	net_message.buffername = "net_message";
	net_message.data = localNetBuf;
	net_message.maxsize = sizeof(localNetBuf);
	net_message.cursize = 0;
	net_message.flags = 0;

	netchan_t chan;
	Q_memset(&chan, 0, sizeof(chan));
	chan.player_slot = 1;
	FillTestNetAdr(chan.remote_address);

	fragbuf_t *frag = (fragbuf_t *)Mem_ZeroMalloc(sizeof(*frag));
	frag->frag_message.buffername = "frag_message";
	frag->frag_message.data = frag->frag_message_buf;
	frag->frag_message.maxsize = sizeof(frag->frag_message_buf);
	frag->frag_message.cursize = 0;
	frag->frag_message.flags = 0;

	byte *p = frag->frag_message_buf;
	const char *filename = "!test";
	const char *compressor = "bz2";
	Q_memcpy(p, filename, Q_strlen(filename) + 1);
	p += Q_strlen(filename) + 1;
	Q_memcpy(p, compressor, Q_strlen(compressor) + 1);
	p += Q_strlen(compressor) + 1;

	const int uncompressedSize = 16;
	Q_memcpy(p, &uncompressedSize, sizeof(uncompressedSize));
	p += sizeof(uncompressedSize);

	*p++ = 0x00;
	frag->frag_message.cursize = p - frag->frag_message_buf;

	chan.incomingready[FRAG_FILE_STREAM] = TRUE;
	chan.incomingbufs[FRAG_FILE_STREAM] = frag;

	qboolean ok = Netchan_CopyFileFragments(&chan);
	CHECK("expected Netchan_CopyFileFragments to return FALSE", ok == FALSE);

	sv_net_incoming_decompression.value = oldDecompression;
	host_client = oldHostClient;
	g_psvs = oldPsvs;
}
