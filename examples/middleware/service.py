"""Serve one idempotent hook over Cap'n Proto and gRPC on loopback."""
import asyncio
import json
from pathlib import Path

import capnp
import grpc
import hook_pb2
import hook_pb2_grpc

schema = capnp.load(str(Path(__file__).resolve().parents[2] /
                        "crates/qora-server/contracts/v1/hook.capnp"))


def invoke(payload):
    event = json.loads(payload)
    if event["version"] != 1:
        raise ValueError("unsupported hook version")
    if event["phase"] == "request":
        if event["path"] == "/private":
            result = {"respond": {"status": 403, "body": "denied\n"}}
        else:
            result = {"set": {"x-via": "external"}, "context": event["method"]}
    else:
        result = {"set": {"x-original-method": event["context"] or "unknown"}}
    return json.dumps(result).encode()


class Primary(schema.Middleware.Server):
    async def invoke(self, input, **kwargs):
        return invoke(input)


class Fallback(hook_pb2_grpc.MiddlewareServicer):
    async def Invoke(self, request, context):
        return hook_pb2.Envelope(json=invoke(request.json))


async def accept(stream):
    await capnp.TwoPartyServer(stream, bootstrap=Primary()).on_disconnect()


async def main():
    async with capnp.kj_loop():
        grpc_server = grpc.aio.server()
        hook_pb2_grpc.add_MiddlewareServicer_to_server(Fallback(), grpc_server)
        grpc_server.add_insecure_port("127.0.0.1:9702")
        await grpc_server.start()
        try:
            server = await capnp.AsyncIoStream.create_server(accept, "127.0.0.1", 9701)
            async with server:
                await server.serve_forever()
        finally:
            await grpc_server.stop(0)


if __name__ == "__main__":
    asyncio.run(main())
