#!/usr/bin/env python3
"""
Asyncio-based low-interaction SSH-like server.
Accepts connections, sends banner, prompts for credentials and commands.
"""

import asyncio
from datetime import datetime, timezone


async def handle_client(reader, writer, banner, logger):
    addr = writer.get_extra_info("peername")
    src_ip = addr[0] if addr else "unknown"
    src_port = addr[1] if addr else 0

    session = {
        "src_ip": src_ip,
        "src_port": src_port,
        "start_time": datetime.now(timezone.utc).isoformat(),
        "username": None,
        "password": None,
        "commands": [],
    }

    try:
        # Send banner
        writer.write(f"{banner}\r\n".encode())
        await writer.drain()

        # Username prompt
        writer.write(b"login as: ")
        await writer.drain()
        username = await read_line(reader)
        session["username"] = username.strip() if username else ""

        # Password prompt
        writer.write(b"password: ")
        await writer.drain()
        password = await read_line(reader)
        session["password"] = password.strip() if password else ""

        # Fake authentication failure loop
        for attempt in range(3):
            writer.write(b"Access denied\r\n")
            writer.write(b"password: ")
            await writer.drain()
            retry_pw = await read_line(reader)
            if retry_pw:
                session["password"] = retry_pw.strip()

        writer.write(b"Access denied\r\n")
        writer.write(b"Connection closed.\r\n")
        await writer.drain()

    except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
        pass
    except Exception as e:
        logger.log_error(src_ip, str(e))
    finally:
        session["end_time"] = datetime.now(timezone.utc).isoformat()
        logger.log_session(session)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def read_line(reader):
    """Read a single line from the client."""
    data = await reader.readline()
    return data.decode(errors="ignore") if data else ""


async def start_server(port, banner, logger):
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, banner, logger),
        "0.0.0.0", port
    )
    async with server:
        await server.serve_forever()