import argparse
from collections.abc import Sequence
import csv
from datetime import datetime
from paramiko import Channel, RSAKey, SSHException, ServerInterface, Transport
from paramiko.common import (
    AUTH_FAILED,
    AUTH_SUCCESSFUL,
    OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED,
    OPEN_SUCCEEDED,
)
import shlex
import socket
import sys
import threading


class HoneypotServer(ServerInterface):
    def get_allowed_auths(self, username: str) -> str:
        if username in ('victim55', 'bob', 'garth22'):
            return 'password'
        return 'none'

    def check_auth_password(self, username: str, password: str) -> int:
        if username in ('victim55', 'bob', 'garth22'):
            return AUTH_SUCCESSFUL
        return AUTH_FAILED

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == 'session':
            return OPEN_SUCCEEDED
        return OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel: Channel) -> bool:
        return True

    def check_channel_pty_request(
            self,
            channel: Channel,
            term: bytes,
            width: int,
            height: int,
            pixelwidth: int,
            pixelheight: int,
            modes: bytes,
    ) -> bool:
        return True


class LogFile:
    def __init__(self, filename: str):
        self._lock = threading.Lock()
        self._next_id = 1
        try:
            with open(filename, mode='r', newline='') as f:
                for row in csv.reader(f):
                    self._next_id = max(self._next_id, int(row[0]) + 1)
        except FileNotFoundError:
            ...
        self._file = open(filename, mode='a', newline='')
        self._writer = csv.writer(self._file)

    def write(self, addr: str, username: str, start: datetime,
              end: datetime, commands: Sequence[str]):
        row = [
            addr,
            username,
            start.isoformat(),
            end.isoformat(),
            "; ".join(commands),
        ]
        with self._lock:
            id = self._next_id
            self._next_id += 1
            row = [str(id), *row]
            self._writer.writerow(row)
            self._file.flush()


def handle_client_connection(conn, addr, log_file: LogFile):
    transport = Transport(conn)
    transport.add_server_key(RSAKey.generate(2048))
    try:
        transport.start_server(server=HoneypotServer())
    except SSHException as e:
        print(f'SSH negotiation failed: {e}', file=sys.stderr)
        return

    if (channel := transport.accept(30)) is None:
        print('No channel', file=sys.stderr)
        return

    username = transport.get_username()
    assert username is not None

    files = {
        'secrets.txt': 'Top secret data: xyz123',
    }
    input_buffer = ''
    done = False
    commands = []

    def write_output(data: str):
        channel.send(data.encode())

    def show_prompt():
        write_output(f'{username}@honeypot:/$ ')

    def exit():
        nonlocal done
        write_output('Bye!\r\n')
        done = True

    def process_command(command: str):
        try:
            args = shlex.split(command)
        except ValueError:
            write_output('Invalid command syntax\r\n')
            return
        if not args:
            return
        commands.append(command)
        cmd = args[0]
        if cmd == 'pwd':
            if len(args) != 1:
                write_output('pwd: too many arguments\r\n')
            else:
                write_output('/\r\n')
        elif cmd == 'ls':
            if len(args) != 1:
                write_output('ls: too many arguments\r\n')
            else:
                write_output(f'{" ".join(files.keys())}\r\n')
        elif cmd == 'echo':
            if len(args) != 4:
                write_output('echo: invalid number of arguments\r\n')
            else:
                _, content, redir, filename = args
                if redir != '>':
                    write_output('echo: invalid syntax\r\n')
                elif not filename.endswith('.txt'):
                    write_output('Unknown file extension\r\n')
                else:
                    files[filename] = content
        elif cmd == 'cat':
            if len(args) != 2:
                write_output('cat: invalid number of arguments\r\n')
            else:
                filename = args[1]
                if not filename.endswith('.txt'):
                    write_output('Unknown file extension\r\n')
                elif filename in files:
                    write_output(f'{files[filename]}\r\n')
                else:
                    write_output(f'File {filename} not found\r\n')
        elif cmd == 'cp':
            if len(args) != 3:
                write_output('cp: invalid number of arguments\r\n')
            else:
                _, src, dst = args
                if not src.endswith('.txt') or not dst.endswith('.txt'):
                    write_output('Unknown file extension\r\n')
                elif src in files:
                    files[dst] = files[src]
                else:
                    write_output(f'File {src} not found\r\n')
        elif cmd == 'exit':
            exit()
        else:
            write_output(f'{cmd}: command not found\r\n')

    start_time = datetime.now()
    try:
        show_prompt()
        while True:
            if done:
                break
            inputs = channel.recv(1024).decode()
            if not inputs:
                break
            for c in inputs:
                if c in ('\r', '\n'):
                    write_output('\r\n')
                    command, input_buffer = input_buffer, ''
                    process_command(command)
                    show_prompt()
                    continue
                if c == '\x04' and not input_buffer:   # ^D
                    exit()
                    continue
                if c in ('\x7f', '\x08'):  # Backspace
                    if input_buffer:
                        input_buffer = input_buffer[:-1]
                        write_output('\b \b')
                    continue
                input_buffer += c
                write_output(c)
    finally:
        end_time = datetime.now()
        log_file.write(
            addr,
            username,
            start_time,
            end_time,
            commands,
        )
        channel.close()
        transport.close()
        conn.close()


def main():
    parser = argparse.ArgumentParser(
        description='Honeypot Command Line Interface')
    parser.add_argument('-p', type=int, default=22, dest='port',
                        help='Port number to listen on (default: 22)')
    args = parser.parse_args()

    log_file = LogFile('logs.csv')

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('localhost', args.port))
        sock.listen()

        while True:
            conn, (addr, _) = sock.accept()
            thread = threading.Thread(
                target=handle_client_connection,
                args=(conn, addr, log_file),
                daemon=True,
            )
            thread.start()


if __name__ == '__main__':
    main()