import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * SMSC Reassembly, End-to-End Message Lifecycle Flows, and Delay/Anomaly Diagnostics.
 * Compatible with Java 8+.
 */
public final class SmscAnalyzer {

    public static final class SmsPart {
        public final int partNum;
        public final CaptureParser.Packet pkt;

        public SmsPart(int partNum, CaptureParser.Packet pkt) {
            this.partNum = partNum;
            this.pkt = pkt;
        }
    }

    public static final class ReassembledSms {
        public String proto;
        public String srcAddr;
        public boolean srcIsAlpha;
        public String dstAddr;
        public int ref;
        public int total;
        public int missingCount;
        public boolean complete;
        public boolean hasError;
        public String fullText;
        public final List<SmsPart> parts = new ArrayList<SmsPart>();
    }

    public static final class FlowEvent {
        public final CaptureParser.Packet pkt;
        public final String role; // START, STEP, END
        public final double tFromStartMs;
        public final double tFromPrevMs;

        public FlowEvent(CaptureParser.Packet pkt, String role, double tFromStartMs, double tFromPrevMs) {
            this.pkt = pkt;
            this.role = role;
            this.tFromStartMs = tFromStartMs;
            this.tFromPrevMs = tFromPrevMs;
        }
    }

    public static final class MessageFlow {
        public int id;
        public String proto;
        public String srcAddr;
        public boolean srcIsAlpha;
        public String dstAddr;
        public String text;
        public final List<CaptureParser.Packet> pkts = new ArrayList<CaptureParser.Packet>();
        public final List<FlowEvent> events = new ArrayList<FlowEvent>();
        public int startPktId;
        public int endPktId;
        public String startTime;
        public String endTime;
        public double durationMs;
        public boolean hasError;
        public boolean hasDelay;
        public boolean isComplete;
        public String status; // ok, err, incomplete
        public String statusLabel;
        public String tids = "";
        public String msgIds = "";
    }

    public static final class SampleRef {
        public final int pktId;
        public final String left;
        public final String right;

        public SampleRef(int pktId, String left, String right) {
            this.pktId = pktId;
            this.left = left;
            this.right = right;
        }
    }

    public static final class Finding {
        public final String id;
        public final String severity; // crit, warn, info
        public final String title;
        public final int count;
        public final String desc;
        public final Set<Integer> pktIds = new LinkedHashSet<Integer>();
        public final List<SampleRef> samples = new ArrayList<SampleRef>();

        public Finding(String id, String severity, String title, int count, String desc) {
            this.id = id;
            this.severity = severity;
            this.title = title;
            this.count = count;
            this.desc = desc;
        }
    }

    public static final class DiagnosticsReport {
        public int matchedTx;
        public double medianRtt;
        public double maxRtt;
        public int delayedCount;
        public int timeoutCount;
        public int totalErrors;
        public final List<Finding> findings = new ArrayList<Finding>();
    }

    private SmscAnalyzer() {}

    public static List<ReassembledSms> buildSmsReassembly(List<CaptureParser.Packet> packets) {
        Map<String, ReassembledSms> groups = new LinkedHashMap<String, ReassembledSms>();
        Map<String, Map<Integer, CaptureParser.Packet>> partsByGroup = new HashMap<String, Map<Integer, CaptureParser.Packet>>();

        for (CaptureParser.Packet pkt : packets) {
            if (pkt.concat == null) continue;
            CaptureParser.ConcatInfo c = pkt.concat;
            String key = pkt.appProto + "|" + pkt.srcAddr + "|" + pkt.dstAddr + "|" + c.ref + "|" + c.total;
            ReassembledSms g = groups.get(key);
            if (g == null) {
                g = new ReassembledSms();
                g.proto = pkt.appProto;
                g.srcAddr = pkt.srcAddr.isEmpty() ? "-" : pkt.srcAddr;
                g.srcIsAlpha = pkt.srcIsAlpha;
                g.dstAddr = pkt.dstAddr.isEmpty() ? "-" : pkt.dstAddr;
                g.ref = c.ref;
                g.total = c.total;
                groups.put(key, g);
                partsByGroup.put(key, new HashMap<Integer, CaptureParser.Packet>());
            }
            if (pkt.hasError) g.hasError = true;
            Map<Integer, CaptureParser.Packet> pmap = partsByGroup.get(key);
            if (!pmap.containsKey(c.part)) pmap.put(c.part, pkt);
        }

        List<ReassembledSms> result = new ArrayList<ReassembledSms>(groups.size());
        for (Map.Entry<String, ReassembledSms> entry : groups.entrySet()) {
            ReassembledSms g = entry.getValue();
            Map<Integer, CaptureParser.Packet> pmap = partsByGroup.get(entry.getKey());
            StringBuilder sb = new StringBuilder();
            int missing = 0;
            for (int i = 1; i <= g.total; i++) {
                CaptureParser.Packet p = pmap.get(i);
                if (p != null) {
                    g.parts.add(new SmsPart(i, p));
                    sb.append(p.smsText);
                } else {
                    g.parts.add(new SmsPart(i, null));
                    missing++;
                    sb.append(" [ЧАСТЬ ").append(i).append(" ОТСУТСТВУЕТ] ");
                }
            }
            g.missingCount = missing;
            g.complete = (missing == 0);
            g.fullText = sb.toString();
            result.add(g);
        }
        return result;
    }

    private static final class TcapDialog {
        String id;
        String otid;
        Integer opCode;
        final List<CaptureParser.Packet> pkts = new ArrayList<CaptureParser.Packet>();
        String msisdn = "";
        String imsi = "";
        String srcAddr = "";
        String dstAddr = "";
        boolean srcIsAlpha;
        CaptureParser.ConcatInfo concat;
        String smsText = "";
        boolean hasError;
        boolean isComplete;
        double startMs;
    }

    private static final class SmppTx {
        String id;
        final List<CaptureParser.Packet> pkts = new ArrayList<CaptureParser.Packet>();
        String srcAddr = "";
        boolean srcIsAlpha;
        String dstAddr = "";
        CaptureParser.ConcatInfo concat;
        String smsText = "";
        boolean isDlr;
        String receiptedId = "";
        String msgId = "";
        boolean hasError;
        boolean isComplete;
        double startMs;
        SmppTx dlrTx;
    }

    public static List<MessageFlow> buildMessageFlows(List<CaptureParser.Packet> packets, double warnMs) {
        for (CaptureParser.Packet p : packets) {
            p.flowId = null;
            p.flowRole = "";
        }

        Map<String, TcapDialog> tcapDialogs = new LinkedHashMap<String, TcapDialog>();
        Map<String, String> dtidToDlg = new HashMap<String, String>();
        Map<String, TcapDialog> sriByImsi = new HashMap<String, TcapDialog>();
        Map<String, TcapDialog> sriByMsisdn = new HashMap<String, TcapDialog>();

        List<SmppTx> smppTxList = new ArrayList<SmppTx>();
        Map<String, SmppTx> smppPending = new HashMap<String, SmppTx>();
        Map<String, SmppTx> smppByMsgId = new HashMap<String, SmppTx>();

        for (CaptureParser.Packet p : packets) {
            List<CaptureParser.TcapMeta> metas = p.tcapMetas;
            for (CaptureParser.TcapMeta tm : metas) {
                TcapDialog dlg = null;
                if ("Begin".equals(tm.tcapType) && !tm.otid.isEmpty()) {
                    dlg = new TcapDialog();
                    dlg.id = "T_" + tm.otid + "_" + p.id;
                    dlg.otid = tm.otid;
                    dlg.opCode = tm.opCode;
                    dlg.pkts.add(p);
                    dlg.msisdn = !tm.msisdn.isEmpty() ? tm.msisdn : p.dstAddr;
                    dlg.imsi = tm.imsi;
                    dlg.srcAddr = p.srcAddr;
                    dlg.dstAddr = p.dstAddr;
                    dlg.srcIsAlpha = p.srcIsAlpha;
                    dlg.concat = p.concat;
                    dlg.smsText = p.smsText;
                    dlg.hasError = p.hasError;
                    dlg.startMs = p.tMs;
                    tcapDialogs.put(dlg.id, dlg);
                    dtidToDlg.put(tm.otid, dlg.id);
                } else if (!tm.dtid.isEmpty() && dtidToDlg.containsKey(tm.dtid)) {
                    dlg = tcapDialogs.get(dtidToDlg.get(tm.dtid));
                    if (!dlg.pkts.contains(p)) dlg.pkts.add(p);
                    if (!tm.imsi.isEmpty() && dlg.imsi.isEmpty()) dlg.imsi = tm.imsi;
                    if (!tm.msisdn.isEmpty() && dlg.msisdn.isEmpty()) dlg.msisdn = tm.msisdn;
                    if (!p.srcAddr.isEmpty() && p.srcIsAlpha) { dlg.srcAddr = p.srcAddr; dlg.srcIsAlpha = true; }
                    if (!p.smsText.isEmpty() && dlg.smsText.isEmpty()) dlg.smsText = p.smsText;
                    if (p.hasError) dlg.hasError = true;
                    if ("End".equals(tm.tcapType) || "Abort".equals(tm.tcapType)) dlg.isComplete = true;
                }
                if (dlg != null && dlg.opCode != null && dlg.opCode == 45) {
                    if (!dlg.imsi.isEmpty()) sriByImsi.put(dlg.imsi, dlg);
                    if (!dlg.msisdn.isEmpty()) sriByMsisdn.put(dlg.msisdn, dlg);
                }
            }

            if (p.smppMeta != null) {
                CaptureParser.SmppMeta sm = p.smppMeta;
                if ("submit_sm".equals(sm.cmdName) || "deliver_sm".equals(sm.cmdName) ||
                    "submit_sm_resp".equals(sm.cmdName) || "deliver_sm_resp".equals(sm.cmdName)) {
                    String ep1 = p.srcIp + ":" + p.srcPort;
                    String ep2 = p.dstIp + ":" + p.dstPort;
                    String pairKey = ep1.compareTo(ep2) < 0 ? (ep1 + "<->" + ep2 + "#" + sm.seqNum) : (ep2 + "<->" + ep1 + "#" + sm.seqNum);
                    if (!sm.isResp) {
                        SmppTx tx = new SmppTx();
                        tx.id = "S_" + p.id;
                        tx.pkts.add(p);
                        tx.srcAddr = p.srcAddr;
                        tx.srcIsAlpha = p.srcIsAlpha;
                        tx.dstAddr = p.dstAddr;
                        tx.concat = p.concat;
                        tx.smsText = p.smsText;
                        tx.isDlr = sm.isDlr;
                        tx.receiptedId = sm.receiptedId;
                        tx.hasError = p.hasError;
                        tx.startMs = p.tMs;
                        smppTxList.add(tx);
                        smppPending.put(pairKey, tx);
                    } else if (smppPending.containsKey(pairKey)) {
                        SmppTx tx = smppPending.remove(pairKey);
                        tx.pkts.add(p);
                        if (!sm.msgId.isEmpty()) { tx.msgId = sm.msgId; smppByMsgId.put(sm.msgId, tx); }
                        if (p.hasError) tx.hasError = true;
                        tx.isComplete = true;
                    }
                }
            }
        }

        List<MessageFlow> flows = new ArrayList<MessageFlow>();
        int flowSeq = 1;
        Set<String> usedDialogs = new HashSet<String>();

        Map<String, List<TcapDialog>> mapGroups = new LinkedHashMap<String, List<TcapDialog>>();
        for (TcapDialog d : tcapDialogs.values()) {
            if (d.opCode == null || (d.opCode != 44 && d.opCode != 46)) continue;
            String key = d.concat != null
                ? (d.srcAddr + "|" + (!d.dstAddr.isEmpty() ? d.dstAddr : d.imsi) + "|" + d.concat.ref + "|" + d.concat.total)
                : d.id;
            List<TcapDialog> grp = mapGroups.get(key);
            if (grp == null) { grp = new ArrayList<TcapDialog>(); mapGroups.put(key, grp); }
            grp.add(d);
        }

        for (List<TcapDialog> grp : mapGroups.values()) {
            List<CaptureParser.Packet> fpkts = new ArrayList<CaptureParser.Packet>();
            TcapDialog first = grp.get(0);
            TcapDialog sriDlg = null;
            if (first.opCode != null && first.opCode == 44) {
                if (!first.imsi.isEmpty() && sriByImsi.containsKey(first.imsi)) sriDlg = sriByImsi.get(first.imsi);
                else if (!first.msisdn.isEmpty() && sriByMsisdn.containsKey(first.msisdn)) sriDlg = sriByMsisdn.get(first.msisdn);
                if (sriDlg != null && !usedDialogs.contains(sriDlg.id) && Math.abs(first.startMs - sriDlg.startMs) <= 120000.0) {
                    usedDialogs.add(sriDlg.id);
                    fpkts.addAll(sriDlg.pkts);
                } else {
                    sriDlg = null;
                }
            }
            Collections.sort(grp, new Comparator<TcapDialog>() {
                @Override
                public int compare(TcapDialog a, TcapDialog b) {
                    int pa = a.concat != null ? a.concat.part : 0;
                    int pb = b.concat != null ? b.concat.part : 0;
                    if (pa != pb) return Integer.compare(pa, pb);
                    return Double.compare(a.startMs, b.startMs);
                }
            });

            StringBuilder text = new StringBuilder();
            boolean hasErr = sriDlg != null && sriDlg.hasError;
            boolean allComplete = true;
            Set<String> tids = new LinkedHashSet<String>();
            if (sriDlg != null) tids.add(sriDlg.otid);

            String alphaSrc = null;
            boolean anyAlpha = false;
            for (TcapDialog d : grp) {
                usedDialogs.add(d.id);
                for (CaptureParser.Packet pk : d.pkts) if (!fpkts.contains(pk)) fpkts.add(pk);
                if (!d.smsText.isEmpty()) text.append(d.smsText);
                if (d.hasError) hasErr = true;
                if (!d.isComplete) allComplete = false;
                tids.add(d.otid);
                if (d.srcIsAlpha && alphaSrc == null) alphaSrc = d.srcAddr;
                if (d.srcIsAlpha) anyAlpha = true;
            }
            Collections.sort(fpkts, new Comparator<CaptureParser.Packet>() {
                @Override public int compare(CaptureParser.Packet a, CaptureParser.Packet b) { return Integer.compare(a.id, b.id); }
            });
            String srcAddr = alphaSrc != null ? alphaSrc : (!first.srcAddr.isEmpty() ? first.srcAddr : (sriDlg != null && !sriDlg.srcAddr.isEmpty() ? sriDlg.srcAddr : "-"));
            String dstAddr = !first.msisdn.isEmpty() ? first.msisdn : (!first.dstAddr.isEmpty() ? first.dstAddr : (sriDlg != null && !sriDlg.msisdn.isEmpty() ? sriDlg.msisdn : (!first.imsi.isEmpty() ? first.imsi : "-")));
            flows.add(finalizeFlow(flowSeq++, "GSM MAP", srcAddr, anyAlpha, dstAddr, text.toString(), fpkts, hasErr, allComplete, String.join(" ", tids), "", warnMs));
        }

        Set<String> usedSmpp = new HashSet<String>();
        for (SmppTx tx : smppTxList) {
            if (tx.isDlr && !tx.receiptedId.isEmpty() && smppByMsgId.containsKey(tx.receiptedId)) {
                smppByMsgId.get(tx.receiptedId).dlrTx = tx;
                usedSmpp.add(tx.id);
            }
        }
        Map<String, List<SmppTx>> smppGroups = new LinkedHashMap<String, List<SmppTx>>();
        for (SmppTx tx : smppTxList) {
            if (usedSmpp.contains(tx.id)) continue;
            String key = tx.concat != null
                ? ("SMPP|" + tx.srcAddr + "|" + tx.dstAddr + "|" + tx.concat.ref + "|" + tx.concat.total)
                : tx.id;
            List<SmppTx> grp = smppGroups.get(key);
            if (grp == null) { grp = new ArrayList<SmppTx>(); smppGroups.put(key, grp); }
            grp.add(tx);
        }
        for (List<SmppTx> grp : smppGroups.values()) {
            Collections.sort(grp, new Comparator<SmppTx>() {
                @Override
                public int compare(SmppTx a, SmppTx b) {
                    int pa = a.concat != null ? a.concat.part : 0;
                    int pb = b.concat != null ? b.concat.part : 0;
                    if (pa != pb) return Integer.compare(pa, pb);
                    return Double.compare(a.startMs, b.startMs);
                }
            });
            List<CaptureParser.Packet> fpkts = new ArrayList<CaptureParser.Packet>();
            StringBuilder text = new StringBuilder();
            boolean hasErr = false, allComplete = true;
            List<String> msgIds = new ArrayList<String>();
            for (SmppTx tx : grp) {
                for (CaptureParser.Packet pk : tx.pkts) if (!fpkts.contains(pk)) fpkts.add(pk);
                if (!tx.smsText.isEmpty()) text.append(tx.smsText);
                if (tx.hasError) hasErr = true;
                if (!tx.isComplete) allComplete = false;
                if (!tx.msgId.isEmpty()) msgIds.add(tx.msgId);
                if (tx.dlrTx != null) {
                    for (CaptureParser.Packet pk : tx.dlrTx.pkts) if (!fpkts.contains(pk)) fpkts.add(pk);
                    if (tx.dlrTx.hasError) hasErr = true;
                    if (!tx.dlrTx.isComplete) allComplete = false;
                }
            }
            Collections.sort(fpkts, new Comparator<CaptureParser.Packet>() {
                @Override public int compare(CaptureParser.Packet a, CaptureParser.Packet b) { return Integer.compare(a.id, b.id); }
            });
            SmppTx first = grp.get(0);
            flows.add(finalizeFlow(flowSeq++, "SMPP", first.srcAddr.isEmpty() ? "-" : first.srcAddr, first.srcIsAlpha,
                first.dstAddr.isEmpty() ? "-" : first.dstAddr, text.toString(), fpkts, hasErr, allComplete, "", String.join(" ", msgIds), warnMs));
        }

        Collections.sort(flows, new Comparator<MessageFlow>() {
            @Override public int compare(MessageFlow a, MessageFlow b) { return Integer.compare(a.startPktId, b.startPktId); }
        });
        return flows;
    }

    private static MessageFlow finalizeFlow(int id, String proto, String srcAddr, boolean srcIsAlpha, String dstAddr,
                                            String text, List<CaptureParser.Packet> pkts, boolean hasError,
                                            boolean isComplete, String tids, String msgIds, double warnMs) {
        MessageFlow f = new MessageFlow();
        f.id = id;
        f.proto = proto;
        f.srcAddr = srcAddr;
        f.srcIsAlpha = srcIsAlpha;
        f.dstAddr = dstAddr;
        f.text = text;
        f.pkts.addAll(pkts);
        f.hasError = hasError;
        f.isComplete = isComplete;
        f.tids = tids;
        f.msgIds = msgIds;

        double startMs = pkts.get(0).tMs;
        double endMs = pkts.get(pkts.size() - 1).tMs;
        f.durationMs = Math.max(0.0, endMs - startMs);

        for (int i = 0; i < pkts.size(); i++) {
            CaptureParser.Packet p = pkts.get(i);
            String role = (i == 0) ? "START" : (i == pkts.size() - 1 ? "END" : "STEP");
            if (p.flowId == null) { p.flowId = id; p.flowRole = role; }
            double fromStart = Math.max(0.0, p.tMs - startMs);
            double fromPrev = (i == 0) ? 0.0 : Math.max(0.0, p.tMs - pkts.get(i - 1).tMs);
            if (fromPrev >= warnMs || (p.rttMs != null && p.rttMs >= warnMs)) f.hasDelay = true;
            f.events.add(new FlowEvent(p, role, fromStart, fromPrev));
        }

        CaptureParser.Packet last = pkts.get(pkts.size() - 1);
        f.startPktId = pkts.get(0).id;
        f.endPktId = last.id;
        f.startTime = pkts.get(0).timeStr;
        f.endTime = last.timeStr;
        if (hasError) { f.status = "err"; f.statusLabel = !last.errText.isEmpty() ? last.errText : "Ошибка"; }
        else if (!isComplete) { f.status = "incomplete"; f.statusLabel = "Нет завершения"; }
        else { f.status = "ok"; f.statusLabel = "Завершено (OK)"; }
        return f;
    }

    private static final Set<Integer> THROTTLE_CODES = new HashSet<Integer>(Arrays.asList(20, 88, 422, 1058, 4103, 4109, 4352, 8217, 8234));
    private static final Set<Integer> ROUTING_CODES = new HashSet<Integer>(Arrays.asList(4363, 4367, 4369, 12301, 1109));
    private static final Set<Integer> SCREENING_CODES = new HashSet<Integer>(Arrays.asList(13, 14, 1107, 1108, 1114, 1115, 4364, 12302, 12304));

    public static DiagnosticsReport analyzeDiagnostics(List<CaptureParser.Packet> packets, List<ReassembledSms> reassembled, double warnMs) {
        DiagnosticsReport report = new DiagnosticsReport();
        if (packets.isEmpty()) return report;

        double lastTMs = packets.get(packets.size() - 1).tMs;
        Map<String, CaptureParser.Packet> tcapBegins = new LinkedHashMap<String, CaptureParser.Packet>();
        Map<String, CaptureParser.Packet> smppReqs = new LinkedHashMap<String, CaptureParser.Packet>();
        Map<String, CaptureParser.Packet> lastSriByMsisdn = new HashMap<String, CaptureParser.Packet>();
        Map<String, List<CaptureParser.Packet>> msisdnAttempts = new LinkedHashMap<String, List<CaptureParser.Packet>>();

        List<Double> allRtts = new ArrayList<Double>();
        List<CaptureParser.Packet> delayedList = new ArrayList<CaptureParser.Packet>();
        List<CaptureParser.Packet> fwDelays = new ArrayList<CaptureParser.Packet>();
        List<CaptureParser.Packet> fwSriList = new ArrayList<CaptureParser.Packet>();
        List<Double> fwGaps = new ArrayList<Double>();
        List<CaptureParser.Packet> timeouts = new ArrayList<CaptureParser.Packet>();
        List<CaptureParser.Packet> throttling = new ArrayList<CaptureParser.Packet>();
        List<CaptureParser.Packet> routing = new ArrayList<CaptureParser.Packet>();
        List<CaptureParser.Packet> screening = new ArrayList<CaptureParser.Packet>();
        List<CaptureParser.Packet> aborts = new ArrayList<CaptureParser.Packet>();

        for (CaptureParser.Packet p : packets) {
            p.rttMs = null; p.pairedPktId = null; p.isTimeout = false; p.isFirewallDelay = false; p.delayHint = "";

            for (CaptureParser.TcapMeta tm : p.tcapMetas) {
                if ("Begin".equals(tm.tcapType) && !tm.otid.isEmpty()) {
                    tcapBegins.put(tm.otid, p);
                } else if (!tm.dtid.isEmpty() && tcapBegins.containsKey(tm.dtid)) {
                    CaptureParser.Packet req = tcapBegins.get(tm.dtid);
                    double rtt = p.tMs - req.tMs;
                    if (rtt >= 0) {
                        p.rttMs = rtt; p.pairedPktId = req.id;
                        req.rttMs = rtt; req.pairedPktId = p.id;
                        allRtts.add(rtt);
                        if (rtt >= warnMs) {
                            p.delayHint = String.format("Долгий ответ TCAP (%.0f мс на #%d)", rtt, req.id);
                            delayedList.add(p);
                        }
                    }
                    if ("End".equals(tm.tcapType) || "Abort".equals(tm.tcapType)) tcapBegins.remove(tm.dtid);
                }

                if (tm.opCode != null && tm.opCode == 45 && !p.dstAddr.isEmpty()) {
                    lastSriByMsisdn.put(p.dstAddr, p);
                } else if (tm.opCode != null && tm.opCode == 44 && !p.dstAddr.isEmpty() && "Begin".equals(tm.tcapType)) {
                    if (lastSriByMsisdn.containsKey(p.dstAddr)) {
                        CaptureParser.Packet sri = lastSriByMsisdn.remove(p.dstAddr);
                        double gap = p.tMs - sri.tMs;
                        if (gap >= warnMs && gap <= 60000.0) {
                            p.isFirewallDelay = true;
                            p.delayHint = String.format("Задержка между SRI (#%d) и MT-FSM: %.0f мс (возможна задержка SMSFW)", sri.id, gap);
                            fwDelays.add(p); fwSriList.add(sri); fwGaps.add(gap);
                        }
                    }
                    List<CaptureParser.Packet> att = msisdnAttempts.get(p.dstAddr);
                    if (att == null) { att = new ArrayList<CaptureParser.Packet>(); msisdnAttempts.put(p.dstAddr, att); }
                    att.add(p);
                }
            }

            if (p.smppMeta != null) {
                String ep1 = p.srcIp + ":" + p.srcPort;
                String ep2 = p.dstIp + ":" + p.dstPort;
                String pairKey = ep1.compareTo(ep2) < 0 ? (ep1 + "<->" + ep2 + "#" + p.smppMeta.seqNum) : (ep2 + "<->" + ep1 + "#" + p.smppMeta.seqNum);
                if (!p.smppMeta.isResp) {
                    smppReqs.put(pairKey, p);
                } else if (smppReqs.containsKey(pairKey)) {
                    CaptureParser.Packet req = smppReqs.remove(pairKey);
                    double rtt = p.tMs - req.tMs;
                    if (rtt >= 0) {
                        p.rttMs = rtt; p.pairedPktId = req.id;
                        req.rttMs = rtt; req.pairedPktId = p.id;
                        allRtts.add(rtt);
                        if (rtt >= warnMs) {
                            p.delayHint = String.format("Долгий ответ SMPP (%.0f мс на #%d)", rtt, req.id);
                            delayedList.add(p);
                        }
                    }
                }
            }

            if (p.hasError) {
                report.totalErrors++;
                int ec = -1;
                try { ec = Integer.parseInt(p.errCode); } catch (NumberFormatException ignored) {}
                if (THROTTLE_CODES.contains(ec)) throttling.add(p);
                if ("UDTS".equals(p.errCode) || ROUTING_CODES.contains(ec)) routing.add(p);
                if (SCREENING_CODES.contains(ec)) screening.add(p);
                if ("TCAP_ABORT".equals(p.errCode) || (p.smppMeta != null && "generic_nack".equals(p.smppMeta.cmdName))) aborts.add(p);
            }
            if (p.tcpRst && (p.protocols.contains("SMPP") || p.srcPort == 2775 || p.dstPort == 2775 || p.srcPort == 6200 || p.dstPort == 6200)) {
                aborts.add(p);
            }
        }

        for (CaptureParser.Packet req : tcapBegins.values()) {
            if (lastTMs - req.tMs >= 3000.0) { req.isTimeout = true; timeouts.add(req); }
        }
        for (CaptureParser.Packet req : smppReqs.values()) {
            if (lastTMs - req.tMs >= 3000.0) { req.isTimeout = true; timeouts.add(req); }
        }

        Collections.sort(allRtts);
        report.matchedTx = allRtts.size();
        report.medianRtt = allRtts.isEmpty() ? 0.0 : allRtts.get(allRtts.size() / 2);
        report.maxRtt = allRtts.isEmpty() ? 0.0 : allRtts.get(allRtts.size() - 1);
        report.delayedCount = delayedList.size() + fwDelays.size();
        report.timeoutCount = timeouts.size();

        if (!delayedList.isEmpty()) {
            Collections.sort(delayedList, new Comparator<CaptureParser.Packet>() {
                @Override public int compare(CaptureParser.Packet a, CaptureParser.Packet b) {
                    return Double.compare(b.rttMs != null ? b.rttMs : 0, a.rttMs != null ? a.rttMs : 0);
                }
            });
            Finding f = new Finding("high-rtt", "crit", String.format("Задержки ответов (RTT >= %.0f мс)", warnMs), delayedList.size(),
                "Транзакции TCAP/SMPP, где ответ от встречного узла шёл дольше заданного порога.");
            for (CaptureParser.Packet p : delayedList) f.pktIds.add(p.id);
            for (int i = 0; i < Math.min(6, delayedList.size()); i++) {
                CaptureParser.Packet p = delayedList.get(i);
                double r = p.rttMs != null ? p.rttMs : 0;
                f.samples.add(new SampleRef(p.id, "#" + p.id + " (" + p.timeStr + ") • " + (!p.dstAddr.isEmpty() ? p.dstAddr : p.appProto),
                    String.format("%.2f с (%.0f мс)", r / 1000.0, r)));
            }
            report.findings.add(f);
        }

        if (!fwDelays.isEmpty()) {
            Finding f = new Finding("fw-delay", "warn", "Задержки между SRI-SM и MT-FSM (возможная задержка SMSFW)", fwDelays.size(),
                "Между SRI-SM и MT-FSM на один и тот же MSISDN прошла большая задержка (SMS Firewall / SFE / роутинг).");
            for (CaptureParser.Packet p : fwDelays) f.pktIds.add(p.id);
            for (int i = 0; i < Math.min(6, fwDelays.size()); i++) {
                CaptureParser.Packet p = fwDelays.get(i);
                f.samples.add(new SampleRef(p.id, "SRI #" + fwSriList.get(i).id + " → MT #" + p.id + " • " + p.dstAddr,
                    String.format("+%.0f мс", fwGaps.get(i))));
            }
            report.findings.add(f);
        }

        if (!timeouts.isEmpty()) {
            Finding f = new Finding("timeouts", "crit", "Транзакции без ответа (Таймауты)", timeouts.size(),
                "Запросы TCAP Begin или SMPP, не получившие ответа в течение >= 3 сек до конца дампа.");
            for (CaptureParser.Packet p : timeouts) f.pktIds.add(p.id);
            for (int i = 0; i < Math.min(6, timeouts.size()); i++) {
                CaptureParser.Packet p = timeouts.get(i);
                f.samples.add(new SampleRef(p.id, "#" + p.id + " (" + p.timeStr + ") • " + p.info, !p.dstAddr.isEmpty() ? p.dstAddr : p.dstIp));
            }
            report.findings.add(f);
        }

        if (!throttling.isEmpty()) {
            Finding f = new Finding("throttling", "crit", "Троттлинг и переполнение очередей", throttling.size(),
                "Ошибки превышения TPS/лицензии или переполнения очередей (ESME_RTHROTTLED, ESME_RMSGQFUL, MAP 4103/4109/4352/8217/8234).");
            for (CaptureParser.Packet p : throttling) f.pktIds.add(p.id);
            for (int i = 0; i < Math.min(6, throttling.size()); i++) {
                CaptureParser.Packet p = throttling.get(i);
                f.samples.add(new SampleRef(p.id, "#" + p.id + " • " + p.errText, !p.dstAddr.isEmpty() ? p.dstAddr : p.srcAddr));
            }
            report.findings.add(f);
        }

        if (!routing.isEmpty()) {
            Finding f = new Finding("routing", "crit", "Проблемы маршрутизации / SCCP UDTS", routing.size(),
                "Возвраты SCCP (UDTS/XUDTS) или ошибки отсутствия маршрута / GT трансляции.");
            for (CaptureParser.Packet p : routing) f.pktIds.add(p.id);
            for (int i = 0; i < Math.min(6, routing.size()); i++) {
                CaptureParser.Packet p = routing.get(i);
                f.samples.add(new SampleRef(p.id, "#" + p.id + " • " + p.errText, p.srcAddr + " → " + p.dstAddr));
            }
            report.findings.add(f);
        }

        List<Map.Entry<String, List<CaptureParser.Packet>>> retries = new ArrayList<Map.Entry<String, List<CaptureParser.Packet>>>();
        for (Map.Entry<String, List<CaptureParser.Packet>> e : msisdnAttempts.entrySet()) {
            if (e.getValue().size() >= 4) retries.add(e);
        }
        if (!retries.isEmpty()) {
            Finding f = new Finding("retries", "warn", "Частые повторные попытки (Ретраи / Петли)", retries.size(),
                "Номера MSISDN с 4+ попытками MT-FSM в этом дампе.");
            for (Map.Entry<String, List<CaptureParser.Packet>> e : retries) {
                for (CaptureParser.Packet p : e.getValue()) f.pktIds.add(p.id);
            }
            for (int i = 0; i < Math.min(6, retries.size()); i++) {
                Map.Entry<String, List<CaptureParser.Packet>> e = retries.get(i);
                f.samples.add(new SampleRef(e.getValue().get(0).id, "MSISDN " + e.getKey(), e.getValue().size() + " попыток"));
            }
            report.findings.add(f);
        }

        if (!screening.isEmpty()) {
            Finding f = new Finding("screening", "info", "Блокировки скринингом / Фаерволом", screening.size(),
                "Отклонения по правилам скрининга, чёрным спискам или CallBarred.");
            for (CaptureParser.Packet p : screening) f.pktIds.add(p.id);
            for (int i = 0; i < Math.min(6, screening.size()); i++) {
                CaptureParser.Packet p = screening.get(i);
                f.samples.add(new SampleRef(p.id, "#" + p.id + " • " + p.errText, p.srcAddr + " → " + p.dstAddr));
            }
            report.findings.add(f);
        }

        List<ReassembledSms> inc = new ArrayList<ReassembledSms>();
        for (ReassembledSms s : reassembled) if (!s.complete) inc.add(s);
        if (!inc.isEmpty()) {
            Finding f = new Finding("incomplete-sms", "warn", "Неполные составные SMS (потеряны части)", inc.size(),
                "Составные сообщения (UDH/SAR), для которых в дампе присутствуют не все сегменты.");
            for (ReassembledSms s : inc) {
                for (SmsPart pt : s.parts) if (pt.pkt != null) f.pktIds.add(pt.pkt.id);
            }
            for (int i = 0; i < Math.min(6, inc.size()); i++) {
                ReassembledSms s = inc.get(i);
                int firstId = 1;
                for (SmsPart pt : s.parts) if (pt.pkt != null) { firstId = pt.pkt.id; break; }
                f.samples.add(new SampleRef(firstId, s.srcAddr + " → " + s.dstAddr + " (Ref=" + s.ref + ")", (s.total - s.missingCount) + "/" + s.total + " частей"));
            }
            report.findings.add(f);
        }

        if (!aborts.isEmpty()) {
            Finding f = new Finding("aborts", "warn", "Разрывы диалогов и сессий (TCAP Abort / NACK / RST)", aborts.size(),
                "Аварийное прерывание TCAP-диалогов, SMPP generic_nack или TCP RST.");
            for (CaptureParser.Packet p : aborts) f.pktIds.add(p.id);
            for (int i = 0; i < Math.min(6, aborts.size()); i++) {
                CaptureParser.Packet p = aborts.get(i);
                f.samples.add(new SampleRef(p.id, "#" + p.id + " • " + p.info, !p.errText.isEmpty() ? p.errText : "TCP RST"));
            }
            report.findings.add(f);
        }

        return report;
    }
}
