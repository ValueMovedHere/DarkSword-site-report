#!/usr/bin/env python3
"""Rate-limited JARM scanner for task-3 (lure/delivery hosts).

Adapted from Salesforce JARM v1.0 (jarm.py, BSD-3-Clause, John Althouse,
Andrew Smart, RJ Nunaly, Mike Brady; Python conversion Caleb Yu). Reference
copy retained at ./jarm_ref.py. Changes: IPv4-first resolution, per-probe
timestamps/peer-IP/error capture, rate limiting (~1 probe/s), JSON output.
"""
import hashlib
import json
import os
import random
import socket
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C

OUT = C.TLS_DIR / 'jarm'

def choose_grease():
    grease_list = [b'\x0a\x0a', b'\x1a\x1a', b'\x2a\x2a', b'\x3a\x3a', b'\x4a\x4a', b'\x5a\x5a', b'\x6a\x6a', b'\x7a\x7a', b'\x8a\x8a', b'\x9a\x9a', b'\xaa\xaa', b'\xba\xba', b'\xca\xca', b'\xda\xda', b'\xea\xea', b'\xfa\xfa']
    return random.choice(grease_list)


def get_ciphers(jarm_details):
    selected_ciphers = b''
    if jarm_details[3] == 'ALL':
        lst = [b'\x00\x16', b'\x00\x33', b'\x00\x67', b'\xc0\x9e', b'\xc0\xa2', b'\x00\x9e', b'\x00\x39', b'\x00\x6b', b'\xc0\x9f', b'\xc0\xa3', b'\x00\x9f', b'\x00\x45', b'\x00\xbe', b'\x00\x88', b'\x00\xc4', b'\x00\x9a', b'\xc0\x08', b'\xc0\x09', b'\xc0\x23', b'\xc0\xac', b'\xc0\xae', b'\xc0\x2b', b'\xc0\x0a', b'\xc0\x24', b'\xc0\xad', b'\xc0\xaf', b'\xc0\x2c', b'\xc0\x72', b'\xc0\x73', b'\xcc\xa9', b'\x13\x02', b'\x13\x01', b'\xcc\x14', b'\xc0\x07', b'\xc0\x12', b'\xc0\x13', b'\xc0\x27', b'\xc0\x2f', b'\xc0\x14', b'\xc0\x28', b'\xc0\x30', b'\xc0\x60', b'\xc0\x61', b'\xc0\x76', b'\xc0\x77', b'\xcc\xa8', b'\x13\x05', b'\x13\x04', b'\x13\x03', b'\xcc\x13', b'\xc0\x11', b'\x00\x0a', b'\x00\x2f', b'\x00\x3c', b'\xc0\x9c', b'\xc0\xa0', b'\x00\x9c', b'\x00\x35', b'\x00\x3d', b'\xc0\x9d', b'\xc0\xa1', b'\x00\x9d', b'\x00\x41', b'\x00\xba', b'\x00\x84', b'\x00\xc0', b'\x00\x07', b'\x00\x04', b'\x00\x05']
    elif jarm_details[3] == 'NO1.3':
        lst = [b'\x00\x16', b'\x00\x33', b'\x00\x67', b'\xc0\x9e', b'\xc0\xa2', b'\x00\x9e', b'\x00\x39', b'\x00\x6b', b'\xc0\x9f', b'\xc0\xa3', b'\x00\x9f', b'\x00\x45', b'\x00\xbe', b'\x00\x88', b'\x00\xc4', b'\x00\x9a', b'\xc0\x08', b'\xc0\x09', b'\xc0\x23', b'\xc0\xac', b'\xc0\xae', b'\xc0\x2b', b'\xc0\x0a', b'\xc0\x24', b'\xc0\xad', b'\xc0\xaf', b'\xc0\x2c', b'\xc0\x72', b'\xc0\x73', b'\xcc\xa9', b'\xcc\x14', b'\xc0\x07', b'\xc0\x12', b'\xc0\x13', b'\xc0\x27', b'\xc0\x2f', b'\xc0\x14', b'\xc0\x28', b'\xc0\x30', b'\xc0\x60', b'\xc0\x61', b'\xc0\x76', b'\xc0\x77', b'\xcc\xa8', b'\xcc\x13', b'\xc0\x11', b'\x00\x0a', b'\x00\x2f', b'\x00\x3c', b'\xc0\x9c', b'\xc0\xa0', b'\x00\x9c', b'\x00\x35', b'\x00\x3d', b'\xc0\x9d', b'\xc0\xa1', b'\x00\x9d', b'\x00\x41', b'\x00\xba', b'\x00\x84', b'\x00\xc0', b'\x00\x07', b'\x00\x04', b'\x00\x05']
    if jarm_details[4] != 'FORWARD':
        lst = cipher_mung(lst, jarm_details[4])
    if jarm_details[5] == 'GREASE':
        lst.insert(0, choose_grease())
    for cipher in lst:
        selected_ciphers += cipher
    return selected_ciphers


def cipher_mung(ciphers, request):
    output = []
    cipher_len = len(ciphers)
    if request == 'REVERSE':
        output = ciphers[::-1]
    elif request == 'BOTTOM_HALF':
        if cipher_len % 2 == 1:
            output = ciphers[int(cipher_len / 2) + 1:]
        else:
            output = ciphers[int(cipher_len / 2):]
    elif request == 'TOP_HALF':
        if cipher_len % 2 == 1:
            output.append(ciphers[int(cipher_len / 2)])
        output += cipher_mung(cipher_mung(ciphers, 'REVERSE'), 'BOTTOM_HALF')
    elif request == 'MIDDLE_OUT':
        middle = int(cipher_len / 2)
        if cipher_len % 2 == 1:
            output.append(ciphers[middle])
            for i in range(1, middle + 1):
                output.append(ciphers[middle + i])
                output.append(ciphers[middle - i])
        else:
            for i in range(1, middle + 1):
                output.append(ciphers[middle - 1 + i])
                output.append(ciphers[middle - i])
    return output


def extension_server_name(host):
    ext_sni = b'\x00\x00'
    ext_sni += struct.pack('>H', len(host) + 5)
    ext_sni += struct.pack('>H', len(host) + 3)
    ext_sni += b'\x00'
    ext_sni += struct.pack('>H', len(host))
    ext_sni += host.encode()
    return ext_sni


def app_layer_proto_negotiation(jarm_details):
    ext = b'\x00\x10'
    if jarm_details[6] == 'RARE_APLN':
        alpns = [b'\x08\x68\x74\x74\x70\x2f\x30\x2e\x39', b'\x08\x68\x74\x74\x70\x2f\x31\x2e\x30', b'\x06\x73\x70\x64\x79\x2f\x31', b'\x06\x73\x70\x64\x79\x2f\x32', b'\x06\x73\x70\x64\x79\x2f\x33', b'\x03\x68\x32\x63', b'\x02\x68\x71']
    else:
        alpns = [b'\x08\x68\x74\x74\x70\x2f\x30\x2e\x39', b'\x08\x68\x74\x74\x70\x2f\x31\x2e\x30', b'\x08\x68\x74\x74\x70\x2f\x31\x2e\x31', b'\x06\x73\x70\x64\x79\x2f\x31', b'\x06\x73\x70\x64\x79\x2f\x32', b'\x06\x73\x70\x64\x79\x2f\x33', b'\x02\x68\x32', b'\x03\x68\x32\x63', b'\x02\x68\x71']
    if jarm_details[8] != 'FORWARD':
        alpns = cipher_mung(alpns, jarm_details[8])
    all_alpns = b''.join(alpns)
    ext += struct.pack('>H', len(all_alpns) + 2)
    ext += struct.pack('>H', len(all_alpns))
    ext += all_alpns
    return ext


def key_share(grease):
    ext = b'\x00\x33'
    if grease:
        share_ext = choose_grease() + b'\x00\x01\x00'
    else:
        share_ext = b''
    share_ext += b'\x00\x1d' + b'\x00\x20' + os.urandom(32)
    ext += struct.pack('>H', len(share_ext) + 2)
    ext += struct.pack('>H', len(share_ext))
    ext += share_ext
    return ext


def supported_versions(jarm_details, grease):
    if jarm_details[7] == '1.2_SUPPORT':
        tls = [b'\x03\x01', b'\x03\x02', b'\x03\x03']
    else:
        tls = [b'\x03\x01', b'\x03\x02', b'\x03\x03', b'\x03\x04']
    if jarm_details[8] != 'FORWARD':
        tls = cipher_mung(tls, jarm_details[8])
    ext = b'\x00\x2b'
    versions = choose_grease() if grease else b''
    for version in tls:
        versions += version
    ext += struct.pack('>H', len(versions) + 1)
    ext += struct.pack('>B', len(versions))
    ext += versions
    return ext


def get_extensions(jarm_details):
    all_extensions = b''
    grease = False
    if jarm_details[5] == 'GREASE':
        all_extensions += choose_grease() + b'\x00\x00'
        grease = True
    all_extensions += extension_server_name(jarm_details[0])
    all_extensions += b'\x00\x17\x00\x00'
    all_extensions += b'\x00\x01\x00\x01\x01'
    all_extensions += b'\xff\x01\x00\x01\x00'
    all_extensions += b'\x00\x0a\x00\x0a\x00\x08\x00\x1d\x00\x17\x00\x18\x00\x19'
    all_extensions += b'\x00\x0b\x00\x02\x01\x00'
    all_extensions += b'\x00\x23\x00\x00'
    all_extensions += app_layer_proto_negotiation(jarm_details)
    all_extensions += b'\x00\x0d\x00\x14\x00\x12\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05\x05\x01\x08\x06\x06\x01\x02\x01'
    all_extensions += key_share(grease)
    all_extensions += b'\x00\x2d\x00\x02\x01\x01'
    if (jarm_details[2] == 'TLS_1.3') or (jarm_details[7] == '1.2_SUPPORT'):
        all_extensions += supported_versions(jarm_details, grease)
    return struct.pack('>H', len(all_extensions)) + all_extensions


def packet_building(jarm_details):
    payload = b'\x16'
    if jarm_details[2] == 'TLS_1.3':
        payload += b'\x03\x01'; client_hello = b'\x03\x03'
    elif jarm_details[2] == 'SSLv3':
        payload += b'\x03\x00'; client_hello = b'\x03\x00'
    elif jarm_details[2] == 'TLS_1':
        payload += b'\x03\x01'; client_hello = b'\x03\x01'
    elif jarm_details[2] == 'TLS_1.1':
        payload += b'\x03\x02'; client_hello = b'\x03\x02'
    else:
        payload += b'\x03\x03'; client_hello = b'\x03\x03'
    client_hello += os.urandom(32)
    session_id = os.urandom(32)
    client_hello += struct.pack('>B', len(session_id)) + session_id
    ciphers = get_ciphers(jarm_details)
    client_hello += struct.pack('>H', len(ciphers)) + ciphers
    client_hello += b'\x01\x00'
    client_hello += get_extensions(jarm_details)
    handshake = b'\x01\x00' + struct.pack('>H', len(client_hello)) + client_hello
    payload += struct.pack('>H', len(handshake)) + handshake
    return payload


def send_packet(host, port, packet, timeout=8):
    sock = None
    ip = None
    try:
        infos = socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
        ip = infos[0][4][0]
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        sock.sendall(packet)
        data = sock.recv(1484)
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        sock.close()
        return bytearray(data), ip, None
    except socket.timeout:
        if sock:
            sock.close()
        return 'TIMEOUT', ip, 'timeout'
    except Exception as e:
        if sock:
            try: sock.close()
            except Exception: pass
        return None, ip, f'{type(e).__name__}: {e}'


def find_extension(ext_type, types, values):
    if ext_type == b'\x00\x10':
        for t, v in zip(types, values):
            if t == ext_type:
                return v[3:].decode(errors='replace')
    else:
        for t, v in zip(types, values):
            if t == ext_type:
                return v.hex()
    return ''


def extract_extension_info(data, counter, server_hello_length):
    try:
        if data[counter + 47] == 11:
            return '|'
        elif (data[counter + 50:counter + 53] == b'\x0e\xac\x0b') or (data[82:85] == b'\x0f\xf0\x0b'):
            return '|'
        elif counter + 42 >= server_hello_length:
            return '|'
        count = 49 + counter
        length = int(data[counter + 47:counter + 49].hex(), 16)
        maximum = length + (count - 1)
        types = []
        values = []
        while count < maximum:
            types.append(data[count:count + 2])
            ext_length = int(data[count + 2:count + 4].hex(), 16)
            if ext_length == 0:
                count += 4
                values.append('')
            else:
                values.append(data[count + 4:count + 4 + ext_length])
                count += ext_length + 4
        result = ''
        alpn = find_extension(b'\x00\x10', types, values)
        result += str(alpn) + '|'
        result += '-'.join(t.hex() for t in types)
        return result
    except IndexError:
        return '|'


def read_packet(data, jarm_details):
    try:
        if data is None:
            return '|||'
        if data[0] == 21:
            return '|||'
        elif (data[0] == 22) and (data[5] == 2):
            server_hello_length = int.from_bytes(data[3:5], 'big')
            counter = data[43]
            selected_cipher = data[counter + 44:counter + 46]
            version = data[9:11]
            jarm = selected_cipher.hex() + '|' + version.hex() + '|'
            jarm += extract_extension_info(data, counter, server_hello_length)
            return jarm
        else:
            return '|||'
    except Exception:
        return '|||'


def cipher_bytes(cipher):
    if cipher == '':
        return '00'
    lst = [b'\x00\x04', b'\x00\x05', b'\x00\x07', b'\x00\x0a', b'\x00\x16', b'\x00\x2f', b'\x00\x33', b'\x00\x35', b'\x00\x39', b'\x00\x3c', b'\x00\x3d', b'\x00\x41', b'\x00\x45', b'\x00\x67', b'\x00\x6b', b'\x00\x84', b'\x00\x88', b'\x00\x9a', b'\x00\x9c', b'\x00\x9d', b'\x00\x9e', b'\x00\x9f', b'\x00\xba', b'\x00\xbe', b'\x00\xc0', b'\x00\xc4', b'\xc0\x07', b'\xc0\x08', b'\xc0\x09', b'\xc0\x0a', b'\xc0\x11', b'\xc0\x12', b'\xc0\x13', b'\xc0\x14', b'\xc0\x23', b'\xc0\x24', b'\xc0\x27', b'\xc0\x28', b'\xc0\x2b', b'\xc0\x2c', b'\xc0\x2f', b'\xc0\x30', b'\xc0\x60', b'\xc0\x61', b'\xc0\x72', b'\xc0\x73', b'\xc0\x76', b'\xc0\x77', b'\xc0\x9c', b'\xc0\x9d', b'\xc0\x9e', b'\xc0\x9f', b'\xc0\xa0', b'\xc0\xa1', b'\xc0\xa2', b'\xc0\xa3', b'\xc0\xac', b'\xc0\xad', b'\xc0\xae', b'\xc0\xaf', b'\xcc\x13', b'\xcc\x14', b'\xcc\xa8', b'\xcc\xa9', b'\x13\x01', b'\x13\x02', b'\x13\x03', b'\x13\x04', b'\x13\x05']
    count = 1
    for b in lst:
        if cipher == b.hex():
            break
        count += 1
    hexvalue = str(hex(count))[2:]
    return ('0' + hexvalue) if len(hexvalue) < 2 else hexvalue


def version_byte(version):
    if version == '':
        return '0'
    options = 'abcdef'
    count = int(version[3:4])
    return options[count]


def jarm_hash(jarm_raw):
    if jarm_raw == '|||,|||,|||,|||,|||,|||,|||,|||,|||,|||':
        return '0' * 62
    fuzzy = ''
    alpns_and_ext = ''
    for handshake in jarm_raw.split(','):
        comps = handshake.split('|')
        fuzzy += cipher_bytes(comps[0]) + version_byte(comps[1])
        alpns_and_ext += comps[2] + comps[3]
    sha256 = hashlib.sha256(alpns_and_ext.encode()).hexdigest()
    fuzzy += sha256[0:32]
    return fuzzy


PROBE_DEFS = [
    ('tls1_2_forward', 'TLS_1.2', 'ALL', 'FORWARD', 'NO_GREASE', 'APLN', '1.2_SUPPORT', 'REVERSE'),
    ('tls1_2_reverse', 'TLS_1.2', 'ALL', 'REVERSE', 'NO_GREASE', 'APLN', '1.2_SUPPORT', 'FORWARD'),
    ('tls1_2_top_half', 'TLS_1.2', 'ALL', 'TOP_HALF', 'NO_GREASE', 'APLN', 'NO_SUPPORT', 'FORWARD'),
    ('tls1_2_bottom_half', 'TLS_1.2', 'ALL', 'BOTTOM_HALF', 'NO_GREASE', 'RARE_APLN', 'NO_SUPPORT', 'FORWARD'),
    ('tls1_2_middle_out', 'TLS_1.2', 'ALL', 'MIDDLE_OUT', 'GREASE', 'RARE_APLN', 'NO_SUPPORT', 'REVERSE'),
    ('tls1_1_middle_out', 'TLS_1.1', 'ALL', 'FORWARD', 'NO_GREASE', 'APLN', 'NO_SUPPORT', 'FORWARD'),
    ('tls1_3_forward', 'TLS_1.3', 'ALL', 'FORWARD', 'NO_GREASE', 'APLN', '1.3_SUPPORT', 'REVERSE'),
    ('tls1_3_reverse', 'TLS_1.3', 'ALL', 'REVERSE', 'NO_GREASE', 'APLN', '1.3_SUPPORT', 'FORWARD'),
    ('tls1_3_invalid', 'TLS_1.3', 'NO1.3', 'FORWARD', 'NO_GREASE', 'APLN', '1.3_SUPPORT', 'FORWARD'),
    ('tls1_3_middle_out', 'TLS_1.3', 'ALL', 'MIDDLE_OUT', 'GREASE', 'APLN', '1.3_SUPPORT', 'REVERSE'),
]


def jarm_host(host, port=443, timeout=8):
    probe_rows = []
    parts = []
    any_timeout = False
    last_ip = None
    for name, ver, ciphers, order, grease, alpn, sup, extorder in PROBE_DEFS:
        jarm_details = [host, port, ver, ciphers, order, grease, alpn, sup, extorder]
        payload = packet_building(jarm_details)
        t0 = C.utc_now()
        data, ip, err = send_packet(host, port, payload, timeout=timeout)
        t1 = C.utc_now()
        if ip: last_ip = ip
        if data == 'TIMEOUT':
            any_timeout = True
            probe_rows.append({'probe': name, 't_start_utc': t0, 't_end_utc': t1, 'peer_ip': ip, 'result': 'TIMEOUT', 'error': err})
            parts = ['|||'] * 10
            break
        ans = read_packet(data, jarm_details)
        raw_hex = bytes(data).hex()[:400] if isinstance(data, (bytes, bytearray)) else None
        probe_rows.append({'probe': name, 't_start_utc': t0, 't_end_utc': t1, 'peer_ip': ip, 'result': ans, 'error': err, 'serverhello_prefix_hex': raw_hex})
        parts.append(ans)
    while len(parts) < 10:
        parts.append('|||')
    jarm_raw = ','.join(parts)
    h = jarm_hash(jarm_raw)
    return {'host': host, 'port': port, 'peer_ip': last_ip or '', 'jarm': h,
            'jarm_raw': jarm_raw, 'any_timeout': any_timeout, 'probes': probe_rows}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    hosts = sys.argv[1:] if len(sys.argv) > 1 else [
        'gepvh.com', '99vv89.com', 'www.99vv82.com', 'qyul30.com', '99jj16.com',
        'qyl0016.com', '99re.me', 'zgg77.com', 'tf.dzhkfz.cn', 'ttfs.wtyubz.top']
    limiter = C.RateLimiter(min_delay=1.05, jitter=0.35)
    results = []
    for host in hosts:
        probes = []
        parts = []
        any_timeout = False
        last_ip = None
        probe_rows = []
        for name, ver, ciphers, order, grease, alpn, sup, extorder in PROBE_DEFS:
            limiter.wait()
            jarm_details = [host, 443, ver, ciphers, order, grease, alpn, sup, extorder]
            payload = packet_building(jarm_details)
            t0 = C.utc_now()
            data, ip, err = send_packet(host, 443, payload, timeout=8)
            t1 = C.utc_now()
            if ip: last_ip = ip
            if data == 'TIMEOUT':
                any_timeout = True
                probe_rows.append({'probe': name, 't_start_utc': t0, 't_end_utc': t1, 'peer_ip': ip, 'result': 'TIMEOUT', 'error': err})
                parts = ['|||'] * 10
                break
            ans = read_packet(data, jarm_details)
            raw_hex = bytes(data).hex()[:400] if isinstance(data, (bytes, bytearray)) else None
            probe_rows.append({'probe': name, 't_start_utc': t0, 't_end_utc': t1, 'peer_ip': ip, 'result': ans, 'error': err, 'serverhello_prefix_hex': raw_hex})
            parts.append(ans)
        while len(parts) < 10:
            parts.append('|||')
        jarm_raw = ','.join(parts)
        h = jarm_hash(jarm_raw)
        rec = {'host': host, 'port': 443, 'collected_utc': C.utc_now(), 'peer_ip': last_ip or '', 'jarm': h,
               'jarm_raw': jarm_raw, 'any_timeout': any_timeout, 'probes': probe_rows}
        C.jwrite(OUT / f'{host}.json', rec)
        results.append(rec)
        print(f"{host}: peer={last_ip} jarm={h} timeout={any_timeout}", flush=True)
    C.jwrite(OUT / 'jarm-results.json', {
        'collected_utc': C.utc_now(),
        'tool': 'jarm_scan.py (adapted from Salesforce JARM v1.0, BSD-3-Clause; see jarm_ref.py)',
        'rate_limit': '~1 probe/sec with jitter', 'hosts': results,
    })
    print('JARM done', C.utc_now())


if __name__ == '__main__':
    main()
