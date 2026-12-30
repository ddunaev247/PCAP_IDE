import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

/**
 * Binary capture parser (.pcap, .pcapng, .cap, .gz) and telecom protocol dissector
 * (SMPP, SCTP, M3UA, SCCP, TCAP, GSM MAP, SMS TPDU/UDH, HTTP, DNS).
 * Compatible with Java 8+.
 */
public final class CaptureParser {

    public static final class ConcatInfo {
        public final int ref;
        public final int total;
        public final int part;

        public ConcatInfo(int ref, int total, int part) {
            this.ref = ref;
            this.total = total;
            this.part = part;
        }
    }

    public static final class Layer {
        public final String name;
        public final Map<String, String> fields = new LinkedHashMap<String, String>();

        public Layer(String name) {
            this.name = name;
        }
    }

    public static final class SmppMeta {
        public String cmdName = "";
        public boolean isResp;
        public long seqNum;
        public int cmdId;
        public boolean isDlr;
        public String msgId = "";
        public String receiptedId = "";
    }

    public static final class TcapMeta {
        public String tcapType = "";
        public String otid = "";
        public String dtid = "";
        public String opName = "";
        public Integer opCode;
        public String compType = "";
        public String imsi = "";
        public String msisdn = "";
    }

    public static final class Packet {
        public int id;
        public long tsSec;
        public long tsUsec;
        public double tMs;
        public String timeStr = "";
        public byte[] raw;
        public int len;

        public final Set<String> protocols = new LinkedHashSet<String>();
        public String appProto = "RAW";
        public String srcIp = "";
        public String dstIp = "";
        public int srcPort;
        public int dstPort;
        public String srcAddr = "";
        public String dstAddr = "";
        public boolean srcIsAlpha;
        public String smsText = "";
        public ConcatInfo concat;

        public boolean hasError;
        public String errCode = "";
        public String errText = "";
        public String errDesc = "";
        public String statusText = "";
        public boolean tcpRst;

        public SmppMeta smppMeta;
        public TcapMeta tcapMeta;
        public final List<TcapMeta> tcapMetas = new ArrayList<TcapMeta>();

        public Double rttMs;
        public Integer pairedPktId;
        public boolean isTimeout;
        public boolean isFirewallDelay;
        public String delayHint = "";

        public Integer flowId;
        public String flowRole = "";

        public String info = "";
        public final List<Layer> layers = new ArrayList<Layer>();
    }

    private static final String GSM7_BASIC =
        "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\u001BÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";

    private static final Map<Integer, String> SMPP_CMDS = new LinkedHashMap<Integer, String>();
    private static final Map<Integer, String> MAP_OPS = new LinkedHashMap<Integer, String>();
    private static final Pattern DLR_ID_PAT = Pattern.compile("\\bid:([^\\s]+)", Pattern.CASE_INSENSITIVE);

    static {
        SMPP_CMDS.put(0x00000001, "bind_receiver");
        SMPP_CMDS.put(0x80000001, "bind_receiver_resp");
        SMPP_CMDS.put(0x00000002, "bind_transmitter");
        SMPP_CMDS.put(0x80000002, "bind_transmitter_resp");
        SMPP_CMDS.put(0x00000003, "query_sm");
        SMPP_CMDS.put(0x80000003, "query_sm_resp");
        SMPP_CMDS.put(0x00000004, "submit_sm");
        SMPP_CMDS.put(0x80000004, "submit_sm_resp");
        SMPP_CMDS.put(0x00000005, "deliver_sm");
        SMPP_CMDS.put(0x80000005, "deliver_sm_resp");
        SMPP_CMDS.put(0x00000006, "unbind");
        SMPP_CMDS.put(0x80000006, "unbind_resp");
        SMPP_CMDS.put(0x00000007, "replace_sm");
        SMPP_CMDS.put(0x80000007, "replace_sm_resp");
        SMPP_CMDS.put(0x00000008, "cancel_sm");
        SMPP_CMDS.put(0x80000008, "cancel_sm_resp");
        SMPP_CMDS.put(0x00000009, "bind_transceiver");
        SMPP_CMDS.put(0x80000009, "bind_transceiver_resp");
        SMPP_CMDS.put(0x0000000B, "outbind");
        SMPP_CMDS.put(0x00000015, "enquire_link");
        SMPP_CMDS.put(0x80000015, "enquire_link_resp");
        SMPP_CMDS.put(0x00000021, "submit_multi");
        SMPP_CMDS.put(0x80000021, "submit_multi_resp");
        SMPP_CMDS.put(0x00000103, "data_sm");
        SMPP_CMDS.put(0x80000103, "data_sm_resp");
        SMPP_CMDS.put(0x80000000, "generic_nack");

        MAP_OPS.put(44, "MT-FSM");
        MAP_OPS.put(45, "SRI-SM");
        MAP_OPS.put(46, "MO-FSM");
        MAP_OPS.put(47, "ReportSMDeliveryStatus");
        MAP_OPS.put(64, "AlertSC");
        MAP_OPS.put(66, "ReadyForSM");
        MAP_OPS.put(2, "UpdateLocation");
        MAP_OPS.put(22, "SendIdentification");
    }

    private CaptureParser() {}

    public static List<Packet> parseFile(Path path) throws IOException {
        byte[] bytes = Files.readAllBytes(path);
        if (bytes.length >= 2 && (bytes[0] & 0xFF) == 0x1F && (bytes[1] & 0xFF) == 0x8B) {
            bytes = gunzip(bytes);
        }
        return parseBytes(bytes);
    }

    private static byte[] gunzip(byte[] gz) throws IOException {
        try (GZIPInputStream gis = new GZIPInputStream(new ByteArrayInputStream(gz));
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = gis.read(buf)) != -1) {
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        }
    }

    public static List<Packet> parseBytes(byte[] bytes) throws IOException {
        if (bytes == null || bytes.length < 24) {
            throw new IOException("Файл слишком мал для PCAP/PCAPNG (< 24 байт).");
        }
        long magicLE = readU32LE(bytes, 0);
        long magicBE = readU32BE(bytes, 0);
        List<Packet> packets = new ArrayList<Packet>();
        SimpleDateFormat timeFmt = new SimpleDateFormat("HH:mm:ss");

        if (magicLE == 0x0A0D0D0AL) {
            int off = 0;
            List<int[]> ifaces = new ArrayList<int[]>(); // [linkType, tsUnit]
            List<Double> tsUnits = new ArrayList<Double>();
            while (off + 12 <= bytes.length) {
                long btype = readU32LE(bytes, off);
                long blenL = readU32LE(bytes, off + 4);
                if (blenL < 12 || blenL > bytes.length - off) break;
                int blen = (int) blenL;
                int bodyStart = off + 8;
                int bodyEnd = off + blen - 4;
                if (btype == 1L && blen >= 20) {
                    int lt = readU16LE(bytes, bodyStart);
                    double tsUnit = 1000000.0;
                    int optOff = bodyStart + 8;
                    while (optOff + 4 <= bodyEnd) {
                        int optCode = readU16LE(bytes, optOff);
                        int optLen = readU16LE(bytes, optOff + 2);
                        optOff += 4;
                        if (optCode == 0 || optOff + optLen > bodyEnd) break;
                        if (optCode == 9 && optLen >= 1) {
                            int resol = bytes[optOff] & 0xFF;
                            if ((resol & 0x80) == 0) tsUnit = Math.pow(10, resol);
                            else tsUnit = Math.pow(2, resol & 0x7F);
                        }
                        optOff += (optLen + 3) & ~3;
                    }
                    ifaces.add(new int[] { lt });
                    tsUnits.add(tsUnit);
                } else if (btype == 6L && blen >= 32) {
                    int ifId = (int) readU32LE(bytes, bodyStart);
                    long tsH = readU32LE(bytes, bodyStart + 4);
                    long tsL = readU32LE(bytes, bodyStart + 8);
                    int capLen = (int) Math.min(readU32LE(bytes, bodyStart + 12), (long) (bodyEnd - (bodyStart + 20)));
                    int pktStart = bodyStart + 20;
                    int pktEnd = Math.min(bodyEnd, pktStart + Math.max(0, capLen));
                    int lt = (ifId >= 0 && ifId < ifaces.size()) ? ifaces.get(ifId)[0] : 1;
                    double unit = (ifId >= 0 && ifId < tsUnits.size()) ? tsUnits.get(ifId) : 1000000.0;
                    double tsBig = tsH * 4294967296.0 + tsL;
                    long tsSec = (long) Math.floor(tsBig / unit);
                    long tsUsec = (long) Math.floor(((tsBig % unit) / unit) * 1000000.0);
                    packets.add(dissectPacket(Arrays.copyOfRange(bytes, pktStart, pktEnd), lt, tsSec, tsUsec, packets.size(), timeFmt));
                }
                off += blen;
            }
        } else if (magicLE == 0xA1B2C3D4L || magicLE == 0xA1B23C4DL || magicBE == 0xA1B2C3D4L || magicBE == 0xA1B23C4DL) {
            boolean isBE = (magicBE == 0xA1B2C3D4L || magicBE == 0xA1B23C4DL);
            boolean isNano = (magicLE == 0xA1B23C4DL || magicBE == 0xA1B23C4DL);
            int linkType = (int) (isBE ? readU32BE(bytes, 20) : readU32LE(bytes, 20));
            int off = 24;
            while (off + 16 <= bytes.length) {
                long tsSec = isBE ? readU32BE(bytes, off) : readU32LE(bytes, off);
                long tsUsec = isBE ? readU32BE(bytes, off + 4) : readU32LE(bytes, off + 4);
                if (isNano) tsUsec /= 1000L;
                long inclL = isBE ? readU32BE(bytes, off + 8) : readU32LE(bytes, off + 8);
                off += 16;
                if (inclL <= 0 || inclL > bytes.length - off) break;
                int incl = (int) inclL;
                packets.add(dissectPacket(Arrays.copyOfRange(bytes, off, off + incl), linkType, tsSec, tsUsec, packets.size(), timeFmt));
                off += incl;
            }
        } else {
            throw new IOException(String.format("Неизвестный формат дампа (Magic: 0x%08x). Ожидается PCAP, PCAPNG или CAP.", magicLE));
        }
        return packets;
    }

    private static Packet dissectPacket(byte[] raw, int linkType, long tsSec, long tsUsec, int idx, SimpleDateFormat timeFmt) {
        Packet res = new Packet();
        res.id = idx + 1;
        res.tsSec = tsSec;
        res.tsUsec = tsUsec;
        res.tMs = tsSec * 1000.0 + tsUsec / 1000.0;
        res.raw = raw;
        res.len = raw.length;
        res.timeStr = timeFmt.format(new Date(tsSec * 1000L)) + String.format(".%03d", (int) (tsUsec / 1000L));

        int ipOff = -1;
        int etherType = 0;
        if (linkType == 1 && raw.length >= 14) {
            etherType = readU16BE(raw, 12);
            ipOff = 14;
            if (etherType == 0x8100 && raw.length >= 18) { etherType = readU16BE(raw, 16); ipOff = 18; }
        } else if (linkType == 113 && raw.length >= 16) {
            etherType = readU16BE(raw, 14);
            ipOff = 16;
            if (etherType == 0x8100 && raw.length >= 20) { etherType = readU16BE(raw, 18); ipOff = 20; }
        } else if (linkType == 276 && raw.length >= 20) {
            etherType = readU16BE(raw, 0);
            ipOff = 20;
            if (etherType == 0x8100 && raw.length >= 24) { etherType = readU16BE(raw, 22); ipOff = 24; }
        } else if (linkType == 101 && raw.length >= 1) {
            etherType = ((raw[0] & 0xFF) >> 4) == 6 ? 0x86DD : 0x0800;
            ipOff = 0;
        } else if (linkType == 0 && raw.length >= 4) {
            etherType = readU32LE(raw, 0) == 2L ? 0x0800 : 0x86DD;
            ipOff = 4;
        }

        if (ipOff < 0 || ipOff >= raw.length) {
            res.info = "Link " + linkType + ", " + raw.length + " B";
            return res;
        }

        int proto = 0;
        int transOff = -1;
        int ipEnd = raw.length;

        if (etherType == 0x0800 && ipOff + 20 <= raw.length) {
            res.protocols.add("IPv4");
            int ihl = (raw[ipOff] & 0x0F) * 4;
            int totLen = readU16BE(raw, ipOff + 2);
            proto = raw[ipOff + 9] & 0xFF;
            res.srcIp = formatIp4(raw, ipOff + 12);
            res.dstIp = formatIp4(raw, ipOff + 16);
            transOff = ipOff + ihl;
            ipEnd = Math.min(raw.length, ipOff + totLen);
            Layer l = new Layer("IPv4");
            l.fields.put("От (Src IP)", res.srcIp);
            l.fields.put("Кому (Dst IP)", res.dstIp);
            l.fields.put("Длина", String.valueOf(totLen));
            res.layers.add(l);
        } else if (etherType == 0x86DD && ipOff + 40 <= raw.length) {
            res.protocols.add("IPv6");
            proto = raw[ipOff + 6] & 0xFF;
            res.srcIp = formatIp6(raw, ipOff + 8);
            res.dstIp = formatIp6(raw, ipOff + 24);
            transOff = ipOff + 40;
            Layer l = new Layer("IPv6");
            l.fields.put("Src IP", res.srcIp);
            l.fields.put("Dst IP", res.dstIp);
            res.layers.add(l);
        } else {
            res.appProto = String.format("ETH(0x%04x)", etherType);
            res.protocols.add(res.appProto);
            res.info = String.format("EtherType 0x%04x", etherType);
            return res;
        }

        if (transOff < 0 || transOff >= ipEnd) return res;

        if (proto == 6 && transOff + 20 <= ipEnd) {
            res.protocols.add("TCP");
            res.appProto = "TCP";
            res.srcPort = readU16BE(raw, transOff);
            res.dstPort = readU16BE(raw, transOff + 2);
            int dataOff = ((raw[transOff + 12] & 0xFF) >> 4) * 4;
            int flags = raw[transOff + 13] & 0xFF;
            List<String> fl = new ArrayList<String>();
            if ((flags & 0x02) != 0) fl.add("SYN");
            if ((flags & 0x10) != 0) fl.add("ACK");
            if ((flags & 0x08) != 0) fl.add("PSH");
            if ((flags & 0x01) != 0) fl.add("FIN");
            if ((flags & 0x04) != 0) { fl.add("RST"); res.tcpRst = true; }
            String flagStr = fl.isEmpty() ? "0" : String.join(",", fl);
            Layer tcpL = new Layer("TCP");
            tcpL.fields.put("Порт от", String.valueOf(res.srcPort));
            tcpL.fields.put("Порт кому", String.valueOf(res.dstPort));
            tcpL.fields.put("Флаги", flagStr);
            res.layers.add(tcpL);

            int payOff = transOff + dataOff;
            if (payOff < ipEnd) {
                byte[] payload = Arrays.copyOfRange(raw, payOff, ipEnd);
                if (!isLikelySmpp(payload) || !dissectSmpp(payload, res)) {
                    String headStr = decodeAscii(payload, 0, Math.min(24, payload.length));
                    if (headStr.startsWith("GET ") || headStr.startsWith("POST ") || headStr.startsWith("PUT ") || headStr.startsWith("DELETE ") || headStr.startsWith("HTTP/1.")) {
                        res.protocols.add("HTTP");
                        res.appProto = "HTTP";
                        String body = decodeUtf8OrLatin(payload, 0, Math.min(1024, payload.length));
                        String firstLine = body.split("\\r?\\n", 2)[0];
                        res.info = firstLine;
                        Layer httpL = new Layer("HTTP");
                        httpL.fields.put("Заголовок", firstLine);
                        httpL.fields.put("Тело", body);
                        res.layers.add(httpL);
                    } else {
                        res.info = "TCP [" + flagStr + "] " + payload.length + " B";
                    }
                }
            } else {
                res.info = "TCP [" + flagStr + "]";
            }
        } else if (proto == 132 && transOff + 12 <= ipEnd) {
            res.protocols.add("SCTP");
            res.appProto = "SCTP";
            res.srcPort = readU16BE(raw, transOff);
            res.dstPort = readU16BE(raw, transOff + 2);
            Layer sctpL = new Layer("SCTP");
            sctpL.fields.put("Порт от", String.valueOf(res.srcPort));
            sctpL.fields.put("Порт кому", String.valueOf(res.dstPort));
            res.layers.add(sctpL);

            int coff = transOff + 12;
            boolean hasData = false;
            List<String> infos = new ArrayList<String>();
            while (coff + 4 <= ipEnd) {
                int ctype = raw[coff] & 0xFF;
                int clen = readU16BE(raw, coff + 2);
                if (clen < 4 || coff + clen > ipEnd) break;
                if (ctype == 0 && clen >= 16) {
                    hasData = true;
                    long ppid = readU32BE(raw, coff + 12);
                    if (ppid == 3L) {
                        String prevInfo = res.info;
                        res.info = "";
                        dissectM3ua(Arrays.copyOfRange(raw, coff + 16, coff + clen), res);
                        if (!res.info.isEmpty()) infos.add(res.info);
                        else if (!prevInfo.isEmpty()) infos.add(prevInfo);
                    } else {
                        infos.add("SCTP DATA " + (clen - 16) + " B");
                    }
                } else if (!hasData) {
                    res.info = ctype == 3 ? "SCTP SACK" : "SCTP Chunk " + ctype;
                }
                coff += (clen + 3) & ~3;
            }
            if (!infos.isEmpty()) {
                res.info = String.join(" | ", infos);
            }
        } else if (proto == 17 && transOff + 8 <= ipEnd) {
            res.protocols.add("UDP");
            res.appProto = "UDP";
            res.srcPort = readU16BE(raw, transOff);
            res.dstPort = readU16BE(raw, transOff + 2);
            if (res.srcPort == 53 || res.dstPort == 53) {
                res.protocols.add("DNS");
                res.appProto = "DNS";
            }
            res.info = res.appProto + " " + res.srcPort + " → " + res.dstPort;
            Layer udpL = new Layer("UDP");
            udpL.fields.put("Порт от", String.valueOf(res.srcPort));
            udpL.fields.put("Порт кому", String.valueOf(res.dstPort));
            res.layers.add(udpL);
        }
        return res;
    }

    private static boolean isLikelySmpp(byte[] buf) {
        if (buf.length < 16) return false;
        long cmdLen = readU32BE(buf, 0);
        int cmdId = (int) readU32BE(buf, 4);
        return cmdLen >= 16 && cmdLen <= 65536 && cmdLen <= buf.length && SMPP_CMDS.containsKey(cmdId);
    }

    private static boolean dissectSmpp(byte[] payload, Packet res) {
        int off = 0;
        List<String> summaries = new ArrayList<String>();
        SmppMeta firstMeta = null;

        while (off + 16 <= payload.length) {
            long cmdLenL = readU32BE(payload, off);
            int cmdId = (int) readU32BE(payload, off + 4);
            int cmdStatus = (int) readU32BE(payload, off + 8);
            long seqNum = readU32BE(payload, off + 12);
            String cmdName = SMPP_CMDS.get(cmdId);
            if (cmdLenL < 16 || off + cmdLenL > payload.length || cmdName == null) break;
            int end = off + (int) cmdLenL;
            boolean isResp = (cmdId & 0x80000000) != 0;
            ErrorDictionary.ErrInfo errInfo = ErrorDictionary.lookupSmpp(cmdStatus);

            Layer l = new Layer("SMPP: " + cmdName);
            l.fields.put("Команда", String.format("%s (0x%08x)", cmdName, cmdId));
            l.fields.put("Длина PDU", String.valueOf(cmdLenL));
            l.fields.put("Статус", cmdStatus + " (" + errInfo.symbol + " — " + errInfo.name + ")");
            l.fields.put("Sequence", String.valueOf(seqNum));

            int p = off + 16;
            String srcAddr = "", dstAddr = "", smsText = "", msgId = "", receiptedId = "";
            int srcTon = 0, dstTon = 0;
            ConcatInfo concat = null;
            boolean isDlr = false;

            if (!isResp && (cmdId == 0x00000004 || cmdId == 0x00000005)) {
                int[] next = new int[1];
                readCString(payload, p, end, next); p = next[0]; // service_type
                if (p + 2 <= end) { srcTon = payload[p++] & 0xFF; p++; }
                srcAddr = readCString(payload, p, end, next); p = next[0];
                if (p + 2 <= end) { dstTon = payload[p++] & 0xFF; p++; }
                dstAddr = readCString(payload, p, end, next); p = next[0];
                int esmClass = p < end ? (payload[p++] & 0xFF) : 0;
                p = Math.min(end, p + 2); // pid, prio
                readCString(payload, p, end, next); p = next[0];
                readCString(payload, p, end, next); p = next[0];
                int regDlv = p < end ? (payload[p++] & 0xFF) : 0;
                if (p < end) p++; // replace
                int dcs = p < end ? (payload[p++] & 0xFF) : 0;
                if (p < end) p++; // dftId
                int smLen = p < end ? (payload[p++] & 0xFF) : 0;
                int smEnd = Math.min(end, p + smLen);
                byte[] smBytes = Arrays.copyOfRange(payload, p, smEnd);
                p = smEnd;

                boolean hasUdh = (esmClass & 0x40) != 0;
                isDlr = (esmClass & 0x04) != 0;
                int bodyOff = 0;
                if (hasUdh && smBytes.length >= 2) {
                    int[] uOut = new int[1];
                    concat = parseUdh(smBytes, uOut);
                    bodyOff = uOut[0];
                }
                byte[] textBytes = Arrays.copyOfRange(smBytes, Math.min(bodyOff, smBytes.length), smBytes.length);
                int codingGroup = (dcs >> 2) & 0x03;
                String encName = "Default/ASCII";
                if (dcs == 0x08 || (codingGroup == 2 && (dcs & 0xF0) == 0x00)) {
                    smsText = decodeUcs2(textBytes);
                    encName = "UCS-2";
                } else if (dcs == 0x04 || (dcs & 0x0C) == 0x04) {
                    smsText = decodeUtf8OrLatin(textBytes, 0, textBytes.length);
                    encName = "8-bit/UTF-8";
                } else {
                    smsText = decodeUtf8OrLatin(textBytes, 0, textBytes.length);
                }

                l.fields.put("Отправитель (source_addr)", srcAddr + " (TON=" + srcTon + ")");
                l.fields.put("Получатель (dest_addr)", dstAddr + " (TON=" + dstTon + ")");
                l.fields.put("esm_class", String.format("0x%02x%s%s", esmClass, hasUdh ? " [UDHI]" : "", isDlr ? " [DLR]" : ""));
                l.fields.put("Кодировка (DCS)", String.format("0x%02x (%s)", dcs, encName));
                l.fields.put("Запрос DLR", String.valueOf(regDlv));
                if (concat != null) l.fields.put("Составное SMS (UDH)", "Ref=" + concat.ref + ", Часть " + concat.part + " из " + concat.total);
                if (!smsText.isEmpty()) l.fields.put("Текст SMS", smsText);
            } else if (!isResp && (cmdId == 0x00000001 || cmdId == 0x00000002 || cmdId == 0x00000009)) {
                int[] next = new int[1];
                String sysId = readCString(payload, p, end, next); p = next[0];
                readCString(payload, p, end, next); p = next[0];
                String sysType = readCString(payload, p, end, next);
                l.fields.put("System ID", sysId);
                if (!sysType.isEmpty()) l.fields.put("System Type", sysType);
            } else if (isResp && (cmdId == 0x80000004 || cmdId == 0x80000005)) {
                int[] next = new int[1];
                msgId = readCString(payload, p, end, next);
                if (!msgId.isEmpty()) l.fields.put("Message ID", msgId);
            }

            Integer sarRef = null, sarTotal = null, sarPart = null;
            while (p + 4 <= end) {
                int tag = readU16BE(payload, p);
                int tlen = readU16BE(payload, p + 2);
                p += 4;
                if (p + tlen > end) break;
                if (tag == 0x020C && tlen >= 2) { sarRef = readU16BE(payload, p); l.fields.put("TLV sar_msg_ref_num", String.valueOf(sarRef)); }
                else if (tag == 0x020E && tlen >= 1) { sarTotal = payload[p] & 0xFF; l.fields.put("TLV sar_total_segments", String.valueOf(sarTotal)); }
                else if (tag == 0x020F && tlen >= 1) { sarPart = payload[p] & 0xFF; l.fields.put("TLV sar_segment_seqnum", String.valueOf(sarPart)); }
                else if (tag == 0x0424) {
                    String payText = decodeUtf8OrLatin(payload, p, p + tlen);
                    l.fields.put("TLV message_payload", payText);
                    if (smsText.isEmpty()) smsText = payText;
                } else if (tag == 0x001E) {
                    int[] dummy = new int[1];
                    receiptedId = readCString(payload, p, p + tlen, dummy);
                    l.fields.put("TLV receipted_message_id", receiptedId);
                } else if (tag == 0x0427 && tlen >= 1) {
                    int st = payload[p] & 0xFF;
                    String stName = ErrorDictionary.SMPP_MSG_STATES.get(st);
                    l.fields.put("TLV message_state", st + " (" + (stName != null ? stName : "UNKNOWN") + ")");
                }
                p += tlen;
            }
            if (concat == null && sarRef != null && sarTotal != null && sarPart != null) {
                concat = new ConcatInfo(sarRef, sarTotal, sarPart);
            }
            if (isDlr && receiptedId.isEmpty() && !smsText.isEmpty()) {
                Matcher dm = DLR_ID_PAT.matcher(smsText);
                if (dm.find()) receiptedId = dm.group(1);
            }

            if (firstMeta == null) {
                firstMeta = new SmppMeta();
                firstMeta.cmdName = cmdName;
                firstMeta.isResp = isResp;
                firstMeta.seqNum = seqNum;
                firstMeta.cmdId = cmdId;
                firstMeta.isDlr = isDlr;
                firstMeta.msgId = msgId;
                firstMeta.receiptedId = receiptedId;
                if (!srcAddr.isEmpty()) { res.srcAddr = srcAddr; res.srcIsAlpha = isAlphaString(srcAddr, srcTon); }
                if (!dstAddr.isEmpty()) res.dstAddr = dstAddr;
                if (concat != null) res.concat = concat;
                if (!smsText.isEmpty()) res.smsText = smsText;
            }
            if (cmdStatus != 0 && !res.hasError) {
                res.hasError = true;
                res.errCode = String.valueOf(cmdStatus);
                res.errText = errInfo.symbol + " (" + cmdStatus + ")";
                res.errDesc = errInfo.name + ": " + errInfo.desc;
            } else if (isResp && cmdStatus == 0 && !res.hasError) {
                res.statusText = "OK (0)";
            }

            StringBuilder sb = new StringBuilder();
            sb.append(cmdName).append(" [seq=").append(seqNum).append("]");
            if (isDlr) sb.append(" (DLR)");
            if (concat != null) sb.append(" [").append(concat.part).append("/").append(concat.total).append("]");
            if (!smsText.isEmpty()) {
                String cut = smsText.replaceAll("\\s+", " ");
                if (cut.length() > 38) cut = cut.substring(0, 38);
                sb.append(" «").append(cut).append("»");
            }
            summaries.add(sb.toString());
            res.layers.add(l);
            off = end;
        }

        if (firstMeta == null) return false;
        res.protocols.add("SMPP");
        res.appProto = "SMPP";
        res.smppMeta = firstMeta;
        res.info = String.join(" | ", summaries);
        return true;
    }

    private static void dissectM3ua(byte[] m3ua, Packet res) {
        if (m3ua.length < 8 || (m3ua[0] & 0xFF) != 1) return;
        int msgClass = m3ua[2] & 0xFF;
        int msgType = m3ua[3] & 0xFF;
        long msgLenL = readU32BE(m3ua, 4);
        if (msgLenL < 8 || msgLenL > m3ua.length) return;
        int msgLen = (int) msgLenL;

        res.protocols.add("M3UA");
        if ("SCTP".equals(res.appProto)) res.appProto = "M3UA";
        String key = msgClass + ":" + msgType;
        String name = "1:1".equals(key) ? "DATA" : ("3:1".equals(key) ? "ASPUP" : ("3:4".equals(key) ? "ASPUP_ACK" :
            ("4:1".equals(key) ? "ASPAC" : ("4:3".equals(key) ? "ASPAC_ACK" : ("3:3".equals(key) ? "BEAT" : "Class=" + msgClass + " Type=" + msgType)))));

        Layer l = new Layer("M3UA (" + name + ")");
        l.fields.put("Сообщение", name);
        l.fields.put("Длина", String.valueOf(msgLen));

        int p = 8;
        byte[] sccpPayload = null;
        while (p + 4 <= msgLen) {
            int tag = readU16BE(m3ua, p);
            int plen = readU16BE(m3ua, p + 2);
            if (plen < 4 || p + plen > msgLen) break;
            if (tag == 0x0210 && plen >= 16) {
                l.fields.put("OPC", String.valueOf(readU32BE(m3ua, p + 4)));
                l.fields.put("DPC", String.valueOf(readU32BE(m3ua, p + 8)));
                int si = m3ua[p + 12] & 0xFF;
                l.fields.put("SI", si == 3 ? "3 (SCCP)" : String.valueOf(si));
                if (si == 3) sccpPayload = Arrays.copyOfRange(m3ua, p + 16, p + plen);
            }
            p += (plen + 3) & ~3;
        }
        res.layers.add(l);
        res.info = "M3UA " + name;
        if (sccpPayload != null) dissectSccp(sccpPayload, res);
    }

    private static void dissectSccp(byte[] sccp, Packet res) {
        if (sccp.length < 4) return;
        int msgType = sccp[0] & 0xFF;
        String typeName;
        if (msgType == 0x09) typeName = "UDT";
        else if (msgType == 0x0A) typeName = "UDTS";
        else if (msgType == 0x11) typeName = "XUDT";
        else if (msgType == 0x12) typeName = "XUDTS";
        else return;

        res.protocols.add("SCCP");
        if ("M3UA".equals(res.appProto) || "SCTP".equals(res.appProto)) res.appProto = "SCCP";

        String cdPa = "", cgPa = "";
        byte[] dataSlice = null;
        if (msgType == 0x09 || msgType == 0x0A) {
            if (sccp.length < 5) return;
            cdPa = decodeSccpAddr(sccp, 2 + (sccp[2] & 0xFF));
            cgPa = decodeSccpAddr(sccp, 3 + (sccp[3] & 0xFF));
            int dOff = 4 + (sccp[4] & 0xFF);
            if (dOff < sccp.length) {
                int dLen = sccp[dOff] & 0xFF;
                dataSlice = Arrays.copyOfRange(sccp, dOff + 1, Math.min(sccp.length, dOff + 1 + dLen));
            }
        } else if (sccp.length >= 7) {
            cdPa = decodeSccpAddr(sccp, 3 + (sccp[3] & 0xFF));
            cgPa = decodeSccpAddr(sccp, 4 + (sccp[4] & 0xFF));
            int dOff = 5 + (sccp[5] & 0xFF);
            if (dOff < sccp.length) {
                int dLen = sccp[dOff] & 0xFF;
                dataSlice = Arrays.copyOfRange(sccp, dOff + 1, Math.min(sccp.length, dOff + 1 + dLen));
            }
        }

        if (!cgPa.isEmpty() && res.srcAddr.isEmpty()) res.srcAddr = cgPa;
        if (!cdPa.isEmpty() && res.dstAddr.isEmpty()) res.dstAddr = cdPa;
        if (msgType == 0x0A || msgType == 0x12) {
            res.hasError = true;
            res.errCode = "UDTS";
            res.errText = "SCCP " + typeName + " (Cause " + (sccp[1] & 0xFF) + ")";
            res.errDesc = "Возврат сообщения SCCP: нет маршрута / трансляции GT или подсистема недоступна.";
        }

        Layer l = new Layer("SCCP (" + typeName + ")");
        l.fields.put("Тип", typeName);
        l.fields.put("От (CgPA GT)", cgPa.isEmpty() ? "-" : cgPa);
        l.fields.put("Кому (CdPA GT)", cdPa.isEmpty() ? "-" : cdPa);
        res.layers.add(l);

        if (dataSlice != null && dataSlice.length > 2) dissectTcapMap(dataSlice, res);
    }

    private static String decodeSccpAddr(byte[] buf, int off) {
        if (off < 0 || off >= buf.length) return "";
        int len = buf[off] & 0xFF;
        if (len == 0 || off + 1 + len > buf.length) return "";
        int start = off + 1;
        int ai = buf[start] & 0xFF;
        int p = 1;
        if ((ai & 0x01) != 0) p += 2;
        if ((ai & 0x02) != 0) p += 1;
        int gti = (ai >> 2) & 0x0F;
        if (gti == 0) return "";
        if (gti == 2) p += 1;
        else if (gti == 3) p += 2;
        else if (gti == 4) p += 3;
        return p < len ? decodeTbcd(buf, start + p, start + len) : "";
    }

    private static final class BerNode {
        int cls;
        boolean constructed;
        int tag;
        byte[] value;
        final List<BerNode> children = new ArrayList<BerNode>();
        int next;
    }

    private static BerNode parseBerTlv(byte[] buf, int off, int end) {
        if (off >= end) return null;
        int b0 = buf[off++] & 0xFF;
        int cls = (b0 >> 6) & 0x03;
        boolean constructed = (b0 & 0x20) != 0;
        int tag = b0 & 0x1F;
        if (tag == 0x1F) {
            tag = 0;
            while (off < end) {
                int b = buf[off++] & 0xFF;
                tag = (tag << 7) | (b & 0x7F);
                if ((b & 0x80) == 0) break;
            }
        }
        if (off >= end) return null;
        int lenByte = buf[off++] & 0xFF;
        int len = 0;
        boolean indef = false;
        if (lenByte == 0x80) {
            indef = true;
        } else if ((lenByte & 0x80) == 0) {
            len = lenByte;
        } else {
            int numOct = lenByte & 0x7F;
            if (off + numOct > end) return null;
            for (int i = 0; i < numOct; i++) len = (len << 8) | (buf[off++] & 0xFF);
        }

        int valStart = off;
        int valEnd = indef ? end : Math.min(end, off + len);
        BerNode node = new BerNode();
        node.cls = cls;
        node.constructed = constructed;
        node.tag = tag;

        if (constructed) {
            int cur = valStart;
            while (cur < valEnd) {
                if (indef && cur + 1 < end && buf[cur] == 0 && buf[cur + 1] == 0) {
                    valEnd = cur;
                    cur += 2;
                    break;
                }
                BerNode child = parseBerTlv(buf, cur, valEnd);
                if (child == null) break;
                node.children.add(child);
                cur = child.next;
            }
            node.next = indef && cur <= end ? cur : valEnd;
        } else {
            node.next = valEnd;
        }
        node.value = Arrays.copyOfRange(buf, valStart, valEnd);
        return node;
    }

    private static int berInt(byte[] b) {
        int v = 0;
        for (byte x : b) v = (v << 8) | (x & 0xFF);
        return v;
    }

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
        return sb.toString();
    }

    private static void dissectTcapMap(byte[] tcapBytes, Packet res) {
        BerNode root = parseBerTlv(tcapBytes, 0, tcapBytes.length);
        if (root == null || root.cls != 1) return;

        String tcapType;
        if (root.tag == 1) tcapType = "Unidirectional";
        else if (root.tag == 2) tcapType = "Begin";
        else if (root.tag == 4) tcapType = "End";
        else if (root.tag == 5) tcapType = "Continue";
        else if (root.tag == 7) tcapType = "Abort";
        else tcapType = "TCAP(" + root.tag + ")";

        res.protocols.add("TCAP");
        String otid = "", dtid = "", opName = "", compType = "", tcapImsi = "", tcapMsisdn = "";
        Integer opCode = null;
        boolean hasMap = false;
        Layer mapLayer = new Layer("GSM MAP");

        for (BerNode ch : root.children) {
            if (ch.cls == 1 && ch.tag == 8) otid = toHex(ch.value);
            else if (ch.cls == 1 && ch.tag == 9) dtid = toHex(ch.value);
            else if (ch.cls == 1 && ch.tag == 12 && !ch.children.isEmpty()) {
                hasMap = true;
                res.protocols.add("GSM MAP");
                res.appProto = "GSM MAP";
                for (BerNode comp : ch.children) {
                    compType = comp.tag == 1 ? "Invoke" : (comp.tag == 2 ? "ReturnResult" : (comp.tag == 3 ? "ReturnError" : (comp.tag == 4 ? "Reject" : "Comp(" + comp.tag + ")")));
                    mapLayer.fields.put("Компонент", compType);
                    if (comp.tag == 3) {
                        for (BerNode ec : comp.children) {
                            if (ec.cls == 0 && ec.tag == 2) {
                                int errCode = berInt(ec.value);
                                ErrorDictionary.ErrInfo info = ErrorDictionary.lookupMap(errCode);
                                res.hasError = true;
                                res.errCode = String.valueOf(errCode);
                                res.errText = "MAP " + errCode + ": " + info.symbol;
                                res.errDesc = info.desc;
                                mapLayer.fields.put("Ошибка MAP", errCode + " (" + info.symbol + ") — " + info.desc);
                            }
                        }
                    } else {
                        BerNode seqNode = comp;
                        if (comp.tag == 2 && comp.children.size() >= 2 && comp.children.get(1).cls == 0 && comp.children.get(1).tag == 16) {
                            seqNode = comp.children.get(1);
                        }
                        BerNode paramNode = null;
                        for (BerNode f : seqNode.children) {
                            if (f.cls == 0 && f.tag == 2 && opCode == null) {
                                if (seqNode == comp && comp.children.get(0) == f) mapLayer.fields.put("Invoke ID", String.valueOf(berInt(f.value)));
                                else opCode = berInt(f.value);
                            } else if (f.cls == 0 && f.tag == 16) {
                                paramNode = f;
                            }
                        }
                        if (seqNode == comp && comp.children.size() >= 2 && comp.children.get(1).cls == 0 && comp.children.get(1).tag == 2) {
                            opCode = berInt(comp.children.get(1).value);
                            paramNode = comp.children.size() > 2 ? comp.children.get(2) : null;
                        }
                        if (opCode != null) {
                            String mName = MAP_OPS.get(opCode);
                            opName = mName != null ? mName : "MAP_OP_" + opCode;
                            mapLayer.fields.put("Операция", opName + " (" + opCode + ")");
                        }
                        if (paramNode != null) {
                            for (BerNode p : paramNode.children) {
                                if (opCode != null && opCode == 45 && p.cls == 2 && p.tag == 0 && !p.constructed) {
                                    String msisdn = decodeMapAddress(p.value);
                                    if (!msisdn.isEmpty()) { res.dstAddr = msisdn; tcapMsisdn = msisdn; mapLayer.fields.put("MSISDN", msisdn); }
                                } else if (opCode != null && opCode == 45 && p.cls == 2 && p.tag == 2 && !p.constructed) {
                                    String sc = decodeMapAddress(p.value);
                                    if (!sc.isEmpty()) { res.srcAddr = sc; mapLayer.fields.put("SMSC GT", sc); }
                                } else if (opCode != null && opCode == 45 && p.cls == 0 && p.tag == 4) {
                                    tcapImsi = decodeTbcd(p.value, 0, p.value.length);
                                    mapLayer.fields.put("IMSI", tcapImsi);
                                }
                                if (opCode != null && (opCode == 44 || opCode == 46)) {
                                    if (p.cls == 2 && (p.tag == 0 || p.tag == 1) && !p.constructed) {
                                        String addr = decodeMapAddress(p.value);
                                        mapLayer.fields.put(p.tag == 0 ? "IMSI" : "MSISDN", addr);
                                        if (p.tag == 0) tcapImsi = addr;
                                        if (p.tag == 1) { tcapMsisdn = addr; if (res.dstAddr.isEmpty()) res.dstAddr = addr; }
                                    } else if (p.cls == 2 && p.tag == 4 && !p.constructed) {
                                        String sc = decodeMapAddress(p.value);
                                        mapLayer.fields.put("SM-RP-OA / SMSC", sc);
                                        if (res.srcAddr.isEmpty()) res.srcAddr = sc;
                                    } else if (p.cls == 0 && p.tag == 4) {
                                        decodeGsmTpdu(p.value, res, mapLayer);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if ("Abort".equals(tcapType)) {
            res.hasError = true;
            res.errCode = "TCAP_ABORT";
            res.errText = "TCAP Abort";
            res.errDesc = "Диалог TCAP прерван (User/Provider Abort).";
        }

        TcapMeta meta = new TcapMeta();
        meta.tcapType = tcapType;
        meta.otid = otid;
        meta.dtid = dtid;
        meta.opName = opName;
        meta.opCode = opCode;
        meta.compType = compType;
        meta.imsi = tcapImsi;
        meta.msisdn = tcapMsisdn;
        res.tcapMeta = meta;
        res.tcapMetas.add(meta);

        Layer tcapL = new Layer("TCAP (" + tcapType + ")");
        tcapL.fields.put("Тип TCAP", tcapType);
        if (!otid.isEmpty()) tcapL.fields.put("OTID", otid);
        if (!dtid.isEmpty()) tcapL.fields.put("DTID", dtid);
        res.layers.add(tcapL);

        if (hasMap) {
            Layer finalMap = new Layer("GSM MAP" + (opName.isEmpty() ? "" : ": " + opName));
            finalMap.fields.putAll(mapLayer.fields);
            res.layers.add(finalMap);
            StringBuilder info = new StringBuilder();
            info.append(tcapType).append(" • ").append(opName.isEmpty() ? (compType.isEmpty() ? "MAP" : compType) : opName);
            if (res.concat != null) info.append(" [").append(res.concat.part).append("/").append(res.concat.total).append("]");
            if (!res.smsText.isEmpty()) {
                String cut = res.smsText.replaceAll("\\s+", " ");
                if (cut.length() > 34) cut = cut.substring(0, 34);
                info.append(" «").append(cut).append("»");
            }
            res.info = info.toString();
        } else {
            res.info = "TCAP " + tcapType;
        }
    }

    private static void decodeGsmTpdu(byte[] tpdu, Packet res, Layer mapLayer) {
        if (tpdu == null || tpdu.length < 3) return;
        int flags = tpdu[0] & 0xFF;
        int mti = flags & 0x03;
        boolean udhi = (flags & 0x40) != 0;
        int p = 1;
        if (mti == 1) p++;

        if (p + 2 <= tpdu.length) {
            int addrDigits = tpdu[p++] & 0xFF;
            int addrType = tpdu[p++] & 0xFF;
            int ton = (addrType >> 4) & 0x07;
            int addrByteLen = (addrDigits + 1) / 2;
            int endAddr = Math.min(tpdu.length, p + addrByteLen);
            byte[] addrBytes = Arrays.copyOfRange(tpdu, p, endAddr);
            p = endAddr;

            String addrStr;
            if (ton == 5) {
                addrStr = decodeGsm7(addrBytes, 0, (addrDigits * 4) / 7);
            } else {
                String tbcd = decodeTbcd(addrBytes, 0, addrBytes.length);
                addrStr = tbcd.length() > addrDigits ? tbcd.substring(0, addrDigits) : tbcd;
            }
            if (mti == 0 && !addrStr.isEmpty()) {
                res.srcAddr = addrStr;
                res.srcIsAlpha = isAlphaString(addrStr, ton);
                mapLayer.fields.put("TP-OA (Отправитель)", addrStr + " (TON=" + ton + ")");
            } else if (mti != 0 && !addrStr.isEmpty()) {
                res.dstAddr = addrStr;
                mapLayer.fields.put("TP-DA (Получатель)", addrStr + " (TON=" + ton + ")");
            }
        }
        if (p + 2 > tpdu.length) return;
        p++; // pid
        int dcs = tpdu[p++] & 0xFF;
        if (mti == 0) p += 7;
        else {
            int vpf = (flags >> 3) & 0x03;
            if (vpf == 2) p += 1;
            else if (vpf == 1 || vpf == 3) p += 7;
        }
        if (p >= tpdu.length) return;
        int udl = tpdu[p++] & 0xFF;
        byte[] udBytes = Arrays.copyOfRange(tpdu, p, tpdu.length);
        boolean isUcs2 = (dcs & 0x0C) == 0x08;
        boolean is8Bit = (dcs & 0x0C) == 0x04;

        ConcatInfo concat = null;
        int bodyOff = 0;
        int udhl = 0;
        if (udhi && udBytes.length >= 2) {
            int[] uOut = new int[1];
            concat = parseUdh(udBytes, uOut);
            udhl = udBytes[0] & 0xFF;
            bodyOff = uOut[0];
            if (concat != null) {
                res.concat = concat;
                mapLayer.fields.put("Составное SMS (UDH)", "Ref=" + concat.ref + ", Часть " + concat.part + " из " + concat.total);
            }
        }
        String text;
        if (isUcs2) {
            byte[] slice = Arrays.copyOfRange(udBytes, Math.min(bodyOff, udBytes.length), udBytes.length);
            text = decodeUcs2(slice);
        } else if (is8Bit) {
            text = decodeUtf8OrLatin(udBytes, Math.min(bodyOff, udBytes.length), udBytes.length);
        } else {
            int skipSeptets = (udhi && udBytes.length >= 2) ? (((udhl + 1) * 8 + 6) / 7) : 0;
            String all7 = decodeGsm7(udBytes, 0, udl);
            text = skipSeptets < all7.length() ? all7.substring(skipSeptets) : "";
        }
        if (!text.isEmpty()) {
            res.smsText = text;
            mapLayer.fields.put("Текст SMS", text);
        }
    }

    private static ConcatInfo parseUdh(byte[] bytes, int[] bodyOffsetOut) {
        if (bytes == null || bytes.length < 2) { bodyOffsetOut[0] = 0; return null; }
        int udhl = bytes[0] & 0xFF;
        if (1 + udhl > bytes.length) { bodyOffsetOut[0] = 0; return null; }
        int off = 1;
        ConcatInfo concat = null;
        while (off + 2 <= 1 + udhl) {
            int iei = bytes[off] & 0xFF;
            int ielen = bytes[off + 1] & 0xFF;
            int ds = off + 2;
            int de = Math.min(1 + udhl, ds + ielen);
            if (iei == 0x00 && de - ds >= 3) {
                concat = new ConcatInfo(bytes[ds] & 0xFF, bytes[ds + 1] & 0xFF, bytes[ds + 2] & 0xFF);
            } else if (iei == 0x08 && de - ds >= 4) {
                concat = new ConcatInfo(readU16BE(bytes, ds), bytes[ds + 2] & 0xFF, bytes[ds + 3] & 0xFF);
            }
            off += 2 + ielen;
        }
        bodyOffsetOut[0] = 1 + udhl;
        return concat;
    }

    private static String decodeGsm7(byte[] bytes, int bitOffset, Integer septetCount) {
        int totalBits = bytes.length * 8 - bitOffset;
        int maxSeptets = septetCount != null ? Math.min(septetCount, totalBits / 7) : totalBits / 7;
        StringBuilder out = new StringBuilder();
        boolean esc = false;
        for (int i = 0; i < maxSeptets; i++) {
            int bitPos = bitOffset + i * 7;
            int byteIdx = bitPos >> 3;
            int shift = bitPos & 7;
            if (byteIdx >= bytes.length) break;
            int val = ((bytes[byteIdx] & 0xFF) >> shift) & 0x7F;
            if (shift > 1 && byteIdx + 1 < bytes.length) {
                val |= ((bytes[byteIdx + 1] & 0xFF) << (8 - shift)) & 0x7F;
            }
            if (esc) {
                out.append(gsm7Ext(val));
                esc = false;
            } else if (val == 0x1B) {
                esc = true;
            } else {
                out.append(val < GSM7_BASIC.length() ? GSM7_BASIC.charAt(val) : ' ');
            }
        }
        return out.toString();
    }

    private static String gsm7Ext(int val) {
        switch (val) {
            case 0x0A: return "\f";
            case 0x14: return "^";
            case 0x28: return "{";
            case 0x29: return "}";
            case 0x2F: return "\\";
            case 0x3C: return "[";
            case 0x3D: return "~";
            case 0x3E: return "]";
            case 0x40: return "|";
            case 0x65: return "€";
            default: return "";
        }
    }

    private static String decodeUcs2(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length / 2);
        for (int i = 0; i + 1 < b.length; i += 2) {
            sb.append((char) (((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF)));
        }
        return sb.toString();
    }

    private static String decodeAscii(byte[] b, int s, int e) {
        StringBuilder sb = new StringBuilder(e - s);
        for (int i = s; i < e; i++) {
            int c = b[i] & 0xFF;
            sb.append((c >= 32 && c < 127) || c == 10 || c == 13 || c == 9 ? (char) c : '.');
        }
        return sb.toString();
    }

    private static String decodeUtf8OrLatin(byte[] b, int s, int e) {
        if (s >= e) return "";
        return new String(b, s, e - s, StandardCharsets.UTF_8);
    }

    private static String decodeTbcd(byte[] b, int s, int e) {
        StringBuilder sb = new StringBuilder((e - s) * 2);
        for (int i = s; i < e; i++) {
            int lo = b[i] & 0x0F;
            int hi = (b[i] >> 4) & 0x0F;
            if (lo < 10) sb.append((char) ('0' + lo)); else if (lo == 0x0A) sb.append('*'); else if (lo == 0x0B) sb.append('#');
            if (hi < 10) sb.append((char) ('0' + hi)); else if (hi == 0x0A) sb.append('*'); else if (hi == 0x0B) sb.append('#');
        }
        return sb.toString();
    }

    private static String decodeMapAddress(byte[] b) {
        if (b == null || b.length < 2) return "";
        return decodeTbcd(b, 1, b.length);
    }

    public static boolean isAlphaString(String str, int ton) {
        if (str == null || str.isEmpty()) return false;
        if (ton == 5) return true;
        for (int i = 0; i < str.length(); i++) {
            char c = str.charAt(i);
            if (Character.isLetter(c)) return true;
        }
        return false;
    }

    private static String readCString(byte[] b, int o, int maxEnd, int[] nextOut) {
        int end = o;
        while (end < maxEnd && b[end] != 0) end++;
        String str = decodeUtf8OrLatin(b, o, end);
        nextOut[0] = end < maxEnd ? end + 1 : end;
        return str;
    }

    private static String formatIp4(byte[] b, int o) {
        return (b[o] & 0xFF) + "." + (b[o + 1] & 0xFF) + "." + (b[o + 2] & 0xFF) + "." + (b[o + 3] & 0xFF);
    }

    private static String formatIp6(byte[] b, int o) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 16; i += 2) {
            if (i > 0) sb.append(':');
            sb.append(Integer.toHexString(readU16BE(b, o + i)));
        }
        return sb.toString();
    }

    private static int readU16BE(byte[] b, int o) { return ((b[o] & 0xFF) << 8) | (b[o + 1] & 0xFF); }
    private static int readU16LE(byte[] b, int o) { return (b[o] & 0xFF) | ((b[o + 1] & 0xFF) << 8); }
    private static long readU32BE(byte[] b, int o) {
        return (((long) (b[o] & 0xFF) << 24) | ((long) (b[o + 1] & 0xFF) << 16) | ((long) (b[o + 2] & 0xFF) << 8) | (b[o + 3] & 0xFF)) & 0xFFFFFFFFL;
    }
    private static long readU32LE(byte[] b, int o) {
        return ((b[o] & 0xFFL) | ((long) (b[o + 1] & 0xFF) << 8) | ((long) (b[o + 2] & 0xFF) << 16) | ((long) (b[o + 3] & 0xFF) << 24)) & 0xFFFFFFFFL;
    }
}
