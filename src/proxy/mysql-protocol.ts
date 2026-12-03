/**
 * MySQL Wire Protocol Packet Parser & Serializer.
 * Lightweight zero-dependency implementation using Node.js Buffer utilities.
 */

export const MYSQL_COM_QUIT = 0x01;
export const MYSQL_COM_INIT_DB = 0x02;
export const MYSQL_COM_QUERY = 0x03;
export const MYSQL_COM_FIELD_LIST = 0x04;
export const MYSQL_COM_PING = 0x0e;
export const MYSQL_COM_STMT_PREPARE = 0x16;
export const MYSQL_COM_STMT_EXECUTE = 0x17;

export interface DecodedMysqlPacket {
  length: number;
  sequenceId: number;
  command?: number;
  payload: Buffer;
  raw: Buffer;
}

/**
 * Checks if buffer contains a complete MySQL packet (4-byte header + payload).
 */
export function hasCompleteMysqlPacket(buffer: Buffer): boolean {
  if (buffer.length < 4) return false;
  const payloadLength = buffer[0] | (buffer[1] << 8) | (buffer[2] << 16);
  return buffer.length >= 4 + payloadLength;
}

/**
 * Decodes the first MySQL packet from an incoming stream buffer.
 */
export function decodeMysqlPacket(buffer: Buffer): DecodedMysqlPacket | null {
  if (buffer.length < 4) return null;

  const length = buffer[0] | (buffer[1] << 8) | (buffer[2] << 16);
  const sequenceId = buffer[3];

  if (buffer.length < 4 + length) return null;

  const payload = buffer.subarray(4, 4 + length);
  const raw = buffer.subarray(0, 4 + length);
  const command = payload.length > 0 ? payload[0] : undefined;

  return {
    length,
    sequenceId,
    command,
    payload,
    raw,
  };
}

/**
 * Checks whether the packet contains an executable SQL query (COM_QUERY or COM_STMT_PREPARE).
 */
export function isMysqlQueryPacket(packet: DecodedMysqlPacket): boolean {
  return packet.command === MYSQL_COM_QUERY || packet.command === MYSQL_COM_STMT_PREPARE;
}

/**
 * Extracts SQL text string from a COM_QUERY or COM_STMT_PREPARE packet.
 */
export function extractSqlFromMysqlPacket(packet: DecodedMysqlPacket): string | null {
  if (!isMysqlQueryPacket(packet) || packet.payload.length <= 1) {
    return null;
  }
  return packet.payload.subarray(1).toString("utf-8");
}

/**
 * Encodes a standard MySQL Error Packet (0xFF).
 */
export function encodeMysqlErrorPacket(options: {
  sequenceId?: number;
  errorCode?: number;
  sqlState?: string;
  message: string;
}): Buffer {
  const sequenceId = options.sequenceId ?? 1;
  const errorCode = options.errorCode ?? 1105; // ER_UNKNOWN_ERROR / generic
  const sqlState = (options.sqlState ?? "HY000").slice(0, 5);
  const msgBuf = Buffer.from(options.message, "utf-8");

  // Payload: 1 byte (0xFF) + 2 bytes errorCode + 1 byte ('#') + 5 bytes sqlState + msgBuf
  const payloadLength = 1 + 2 + 1 + 5 + msgBuf.length;
  const packet = Buffer.alloc(4 + payloadLength);

  // 3-byte payload length (little-endian)
  packet[0] = payloadLength & 0xff;
  packet[1] = (payloadLength >> 8) & 0xff;
  packet[2] = (payloadLength >> 16) & 0xff;
  // 1-byte sequence ID
  packet[3] = sequenceId & 0xff;

  // 0xFF error marker
  packet[4] = 0xff;
  // Error code (uint16 LE)
  packet.writeUInt16LE(errorCode, 5);
  // SQL state marker '#'
  packet[7] = 0x23;
  // 5-byte SQL state
  packet.write(sqlState, 8, 5, "ascii");
  // Error message
  msgBuf.copy(packet, 13);

  return packet;
}

/**
 * Encodes a standard MySQL OK Packet (0x00).
 */
export function encodeMysqlOkPacket(options: {
  sequenceId?: number;
  affectedRows?: number;
  lastInsertId?: number;
  serverStatus?: number;
  warnings?: number;
}): Buffer {
  const sequenceId = options.sequenceId ?? 1;
  const affectedRows = options.affectedRows ?? 0;
  const lastInsertId = options.lastInsertId ?? 0;
  const serverStatus = options.serverStatus ?? 0x0002; // AUTOCOMMIT
  const warnings = options.warnings ?? 0;

  // Simple OK packet: 0x00 + affectedRows (1 byte) + lastInsertId (1 byte) + status (2 bytes) + warnings (2 bytes)
  const payloadLength = 1 + 1 + 1 + 2 + 2;
  const packet = Buffer.alloc(4 + payloadLength);

  packet[0] = payloadLength & 0xff;
  packet[1] = (payloadLength >> 8) & 0xff;
  packet[2] = (payloadLength >> 16) & 0xff;
  packet[3] = sequenceId & 0xff;

  packet[4] = 0x00; // OK marker
  packet[5] = affectedRows & 0xff;
  packet[6] = lastInsertId & 0xff;
  packet.writeUInt16LE(serverStatus, 7);
  packet.writeUInt16LE(warnings, 9);

  return packet;
}

/**
 * Encodes a MySQL COM_QUERY (0x03) packet after RLS rewriting.
 */
export function encodeMysqlQueryPacket(sql: string, sequenceId = 0): Buffer {
  const sqlBuf = Buffer.from(sql, "utf-8");
  const payloadLength = 1 + sqlBuf.length;
  const pkt = Buffer.alloc(4 + payloadLength);
  pkt[0] = payloadLength & 0xff;
  pkt[1] = (payloadLength >> 8) & 0xff;
  pkt[2] = (payloadLength >> 16) & 0xff;
  pkt[3] = sequenceId & 0xff;
  pkt[4] = MYSQL_COM_QUERY;
  sqlBuf.copy(pkt, 5);
  return pkt;
}

/**
 * Extracts column name from a MySQL ColumnDefinition41 metadata packet.
 */
export function decodeMysqlColumnDefName(packetRaw: Buffer): string | null {
  if (packetRaw.length < 8) return null;
  let offset = 4;
  // ColumnDefinition41 has 5 length-encoded strings: catalog, schema, table, org_table, name
  const readLenEncStr = (): string | null => {
    if (offset >= packetRaw.length) return null;
    const first = packetRaw[offset++];
    if (first === 0xfb) return "";
    let len = first;
    if (first === 0xfc) {
      if (offset + 2 > packetRaw.length) return null;
      len = packetRaw.readUInt16LE(offset);
      offset += 2;
    } else if (first === 0xfd) {
      if (offset + 3 > packetRaw.length) return null;
      len = packetRaw[offset] | (packetRaw[offset + 1] << 8) | (packetRaw[offset + 2] << 16);
      offset += 3;
    }
    if (offset + len > packetRaw.length) return null;
    const str = packetRaw.toString("utf-8", offset, offset + len);
    offset += len;
    return str;
  };
  readLenEncStr(); // catalog
  readLenEncStr(); // schema
  readLenEncStr(); // table
  readLenEncStr(); // org_table
  return readLenEncStr(); // column name
}

export const MYSQL_COM_STMT_CLOSE = 0x19;

export interface MysqlStmtExecuteInfo {
  stmtId: number;
  flags: number;
  iterationCount: number;
  params: string[];
}

export function encodeMysqlStmtPrepareOk(options: {
  stmtId: number;
  numColumns?: number;
  numParams?: number;
  sequenceId?: number;
}): Buffer {
  const pkt = Buffer.alloc(4 + 12);
  pkt[0] = 12;
  pkt[3] = (options.sequenceId ?? 1) & 0xff;
  pkt[4] = 0x00; // OK header
  pkt.writeUInt32LE(options.stmtId, 5);
  pkt.writeUInt16LE(options.numColumns ?? 0, 9);
  pkt.writeUInt16LE(options.numParams ?? 0, 11);
  pkt[13] = 0x00; // reserved_1
  pkt.writeUInt16LE(0, 14); // warning_count
  return pkt;
}

export function parseMysqlStmtPrepareOk(packet: DecodedMysqlPacket): {
  stmtId: number;
  numColumns: number;
  numParams: number;
} | null {
  if (packet.payload.length < 12 || packet.payload[0] !== 0x00) return null;
  return {
    stmtId: packet.payload.readUInt32LE(1),
    numColumns: packet.payload.readUInt16LE(5),
    numParams: packet.payload.readUInt16LE(7),
  };
}

export function parseMysqlStmtExecute(
  packet: DecodedMysqlPacket,
  numParams = 0,
): MysqlStmtExecuteInfo | null {
  if (packet.command !== MYSQL_COM_STMT_EXECUTE || packet.payload.length < 10) return null;
  const p = packet.payload;
  const stmtId = p.readUInt32LE(1);
  const flags = p[5];
  const iterationCount = p.readUInt32LE(6);
  const params: string[] = [];

  let offset = 10;
  const effectiveParams = Math.max(0, numParams);
  if (effectiveParams > 0 && offset < p.length) {
    const nullBitmapLen = Math.floor((effectiveParams + 7) / 8);
    if (offset + nullBitmapLen > p.length) {
      return { stmtId, flags, iterationCount, params };
    }
    const nullBitmap = p.subarray(offset, offset + nullBitmapLen);
    offset += nullBitmapLen;

    const newParamsBoundFlag = offset < p.length ? p[offset++] : 0;
    const types: number[] = [];
    if (newParamsBoundFlag === 1) {
      for (let i = 0; i < effectiveParams && offset + 2 <= p.length; i++) {
        types.push(p[offset]);
        offset += 2; // field_type + unsigned flag
      }
    }

    for (let i = 0; i < effectiveParams; i++) {
      const isNull = (nullBitmap[Math.floor(i / 8)] & (1 << (i % 8))) !== 0;
      if (isNull) {
        params.push("NULL");
        continue;
      }
      const fieldType = types[i] ?? 0xfe; // MYSQL_TYPE_STRING fallback
      if (fieldType === 0x03 && offset + 4 <= p.length) {
        params.push(String(p.readInt32LE(offset)));
        offset += 4;
      } else if (fieldType === 0x08 && offset + 8 <= p.length) {
        params.push(p.readBigInt64LE(offset).toString());
        offset += 8;
      } else if (offset < p.length) {
        // Length-encoded string
        const first = p[offset++];
        let len = first;
        if (first === 0xfc && offset + 2 <= p.length) {
          len = p.readUInt16LE(offset);
          offset += 2;
        } else if (first === 0xfd && offset + 3 <= p.length) {
          len = p[offset] | (p[offset + 1] << 8) | (p[offset + 2] << 16);
          offset += 3;
        }
        const val = p.toString("utf-8", offset, Math.min(p.length, offset + len));
        offset += len;
        params.push(`'${val.replace(/'/g, "''")}'`);
      }
    }
  }

  return { stmtId, flags, iterationCount, params };
}

export function encodeMysqlStmtExecute(options: {
  stmtId: number;
  params?: string[];
  sequenceId?: number;
}): Buffer {
  const params = options.params || [];
  const header = Buffer.alloc(10);
  header[0] = MYSQL_COM_STMT_EXECUTE;
  header.writeUInt32LE(options.stmtId, 1);
  header[5] = 0; // CURSOR_TYPE_NO_CURSOR
  header.writeUInt32LE(1, 6); // iteration_count

  const parts: Buffer[] = [header];
  if (params.length > 0) {
    const nullBitmapLen = Math.floor((params.length + 7) / 8);
    parts.push(Buffer.alloc(nullBitmapLen)); // all non-null
    parts.push(Buffer.from([1])); // new_params_bound_flag
    const typeBuf = Buffer.alloc(params.length * 2);
    for (let i = 0; i < params.length; i++) {
      typeBuf[i * 2] = 0xfe; // MYSQL_TYPE_STRING
      typeBuf[i * 2 + 1] = 0x00;
    }
    parts.push(typeBuf);
    for (const val of params) {
      const strBuf = Buffer.from(val, "utf-8");
      if (strBuf.length < 251) {
        parts.push(Buffer.from([strBuf.length]), strBuf);
      } else {
        const lenBuf = Buffer.from([0xfc, strBuf.length & 0xff, (strBuf.length >> 8) & 0xff]);
        parts.push(lenBuf, strBuf);
      }
    }
  }

  const payload = Buffer.concat(parts);
  const frame = Buffer.alloc(4 + payload.length);
  frame[0] = payload.length & 0xff;
  frame[1] = (payload.length >> 8) & 0xff;
  frame[2] = (payload.length >> 16) & 0xff;
  frame[3] = (options.sequenceId ?? 0) & 0xff;
  payload.copy(frame, 4);
  return frame;
}

export function reconstructMysqlPreparedSql(sqlTemplate: string, params: string[]): string {
  let idx = 0;
  return sqlTemplate.replace(/\?/g, () => (idx < params.length ? params[idx++] : "?"));
}
