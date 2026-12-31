import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JTree;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.UIManager;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.event.ListSelectionEvent;
import javax.swing.event.ListSelectionListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.awt.datatransfer.DataFlavor;
import java.awt.dnd.DnDConstants;
import java.awt.dnd.DropTarget;
import java.awt.dnd.DropTargetDropEvent;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * PCAP IDE — Standalone Java Swing Desktop Application (no browser required).
 * Compatible with Java 8+.
 */
public class PcapIdeDesktop extends JFrame {

    private boolean darkTheme = true;

    // Palette
    private Color bgCanvas, bgSurface, bgElevated, bgSelected, borderCol;
    private Color textPrimary, textSecondary, textMuted;
    private Color colAccent, colOk, colWarn, colErr, colAlpha;
    private Color rowErrBg, rowDelayBg, rowFlowBg, rowMatchBg;

    private final Font fontSans = new Font("Segoe UI", Font.PLAIN, 12);
    private final Font fontBold = new Font("Segoe UI", Font.BOLD, 12);
    private final Font fontMono = new Font("Consolas", Font.PLAIN, 12);

    // State
    private List<CaptureParser.Packet> allPackets = new ArrayList<CaptureParser.Packet>();
    private List<CaptureParser.Packet> filteredPackets = new ArrayList<CaptureParser.Packet>();
    private List<SmscAnalyzer.ReassembledSms> reassembledSms = new ArrayList<SmscAnalyzer.ReassembledSms>();
    private List<SmscAnalyzer.MessageFlow> allFlows = new ArrayList<SmscAnalyzer.MessageFlow>();
    private List<SmscAnalyzer.MessageFlow> filteredFlows = new ArrayList<SmscAnalyzer.MessageFlow>();
    private SmscAnalyzer.DiagnosticsReport diagnostics = new SmscAnalyzer.DiagnosticsReport();
    private final Map<String, Integer> protoCounts = new LinkedHashMap<String, Integer>();
    private final Set<String> selectedProtos = new LinkedHashSet<String>();
    private Set<Integer> customIdFilter = null;
    private Integer selectedPacketId = null;
    private Integer activeFlowId = null;

    // UI Components
    private final JLabel lblMeta = new JLabel("Локально в памяти (Java Swing Desktop)");
    private final JLabel lblFilterSummary = new JLabel("");
    private final JPanel protoPanel = new JPanel();
    private final JTextField txtSrc = new JTextField();
    private final JTextField txtDst = new JTextField();
    private final JTextField txtAlpha = new JTextField();
    private final JTextField txtSearch = new JTextField();
    private final JTextField txtDelayMs = new JTextField("500");
    private final JCheckBox chkHlSrc = new JCheckBox("Подсветка", true);
    private final JCheckBox chkHlDst = new JCheckBox("Подсветка", true);
    private final JCheckBox chkHlAlpha = new JCheckBox("Подсветка", true);
    private final JCheckBox chkOnlyAlpha = new JCheckBox("Только с альфа-именем");
    private final JCheckBox chkOnlyDelayed = new JCheckBox("Только с задержкой (>= порога)");
    private final JCheckBox chkOnlyErrors = new JCheckBox("Только с ошибками");
    private final JCheckBox chkOnlyMulti = new JCheckBox("Только составные SMS");
    private final JButton btnClearCustom = new JButton("Сбросить выборку");

    private final JTabbedPane tabs = new JTabbedPane();
    private final PacketTableModel pktModel = new PacketTableModel();
    private final JTable pktTable = new JTable(pktModel);
    private final JLabel lblDetailSummary = new JLabel("Выберите пакет в таблице для просмотра деталей");
    private final JButton btnJumpFlow = new JButton("🔗 Цепочка SMS");
    private final JButton btnIsolateFlow = new JButton("🔎 Только цепочка");
    private final JButton btnJumpPair = new JButton("⇄ К паре");
    private final JTree detailTree = new JTree(new DefaultMutableTreeNode("Слои протоколов"));
    private final JTextArea hexArea = new JTextArea();

    // Flows tab
    private final JTextField txtFlowSearch = new JTextField();
    private final JCheckBox chkFlowErr = new JCheckBox("Только с ошибками");
    private final JCheckBox chkFlowDelay = new JCheckBox("С задержкой");
    private final JCheckBox chkFlowInc = new JCheckBox("Без завершения");
    private final FlowTableModel flowModel = new FlowTableModel();
    private final JTable flowTable = new JTable(flowModel);
    private final JPanel flowTimelinePanel = new JPanel();

    // Diagnostics tab
    private final JPanel diagPanel = new JPanel();

    // Reassembly tab
    private final ReasmTableModel reasmModel = new ReasmTableModel();
    private final JTable reasmTable = new JTable(reasmModel);
    private final JTextArea reasmTextArea = new JTextArea();

    // Stats tab
    private final JTextArea statsArea = new JTextArea();

    public PcapIdeDesktop(Path initialFile) {
        super("PCAP IDE — SMSC & SS7 Dump Inspector (Java Desktop)");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1440, 900);
        setLocationRelativeTo(null);

        applyPalette();
        buildUi();
        applyThemeToTree(getContentPane());
        installDropTarget();
        wireEvents();

        if (initialFile != null) {
            loadDumpFile(initialFile.toFile());
        }
    }

    private void applyPalette() {
        if (darkTheme) {
            bgCanvas = new Color(0x11, 0x13, 0x18);
            bgSurface = new Color(0x17, 0x1A, 0x21);
            bgElevated = new Color(0x1E, 0x22, 0x2B);
            bgSelected = new Color(0x1E, 0x32, 0x4D);
            borderCol = new Color(0x2A, 0x30, 0x3C);
            textPrimary = new Color(0xE2, 0xE8, 0xF0);
            textSecondary = new Color(0x94, 0xA3, 0xB8);
            textMuted = new Color(0x64, 0x74, 0x8B);
            colAccent = new Color(0x3B, 0x82, 0xF6);
            colOk = new Color(0x22, 0xC5, 0x5E);
            colWarn = new Color(0xF5, 0x9E, 0x0B);
            colErr = new Color(0xEF, 0x44, 0x44);
            colAlpha = new Color(0xA7, 0x8B, 0xFA);
            rowErrBg = new Color(0x3B, 0x19, 0x1E);
            rowDelayBg = new Color(0x36, 0x28, 0x14);
            rowFlowBg = new Color(0x18, 0x26, 0x3A);
            rowMatchBg = new Color(0x33, 0x29, 0x15);
        } else {
            bgCanvas = new Color(0xF4, 0xF6, 0xF9);
            bgSurface = Color.WHITE;
            bgElevated = new Color(0xF8, 0xFA, 0xFC);
            bgSelected = new Color(0xDC, 0xEB, 0xFF);
            borderCol = new Color(0xE2, 0xE8, 0xF0);
            textPrimary = new Color(0x0F, 0x17, 0x2A);
            textSecondary = new Color(0x47, 0x55, 0x69);
            textMuted = new Color(0x94, 0xA3, 0xB8);
            colAccent = new Color(0x25, 0x63, 0xEB);
            colOk = new Color(0x16, 0xA3, 0x4A);
            colWarn = new Color(0xD9, 0x77, 0x06);
            colErr = new Color(0xDC, 0x26, 0x26);
            colAlpha = new Color(0x7C, 0x3A, 0xED);
            rowErrBg = new Color(0xFE, 0xE2, 0xE2);
            rowDelayBg = new Color(0xFE, 0xF3, 0xC7);
            rowFlowBg = new Color(0xE0, 0xED, 0xFF);
            rowMatchBg = new Color(0xFE, 0xF9, 0xC3);
        }
    }

    private void buildUi() {
        JPanel root = new JPanel(new BorderLayout());
        setContentPane(root);

        // Header Bar
        JPanel header = new JPanel(new BorderLayout(12, 0));
        header.setBorder(new EmptyBorder(8, 12, 8, 12));
        JPanel brandBox = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        JLabel badge = new JLabel(" PCAP IDE ");
        badge.setOpaque(true);
        badge.setBackground(colAccent);
        badge.setForeground(Color.WHITE);
        badge.setFont(fontBold);
        JLabel title = new JLabel("SMSC & SS7 Desktop Inspector");
        title.setFont(new Font("Segoe UI", Font.BOLD, 14));
        brandBox.add(badge);
        brandBox.add(title);
        brandBox.add(Box.createHorizontalStrut(12));
        brandBox.add(lblMeta);

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        JButton btnOpen = new JButton("📂 Открыть дамп (.pcap/.pcapng/.cap)");
        JButton btnErrors = new JButton("📖 Коды ошибок");
        JButton btnTheme = new JButton("🌓 Тема");
        JButton btnClear = new JButton("🧹 Очистить");
        btnOpen.setFont(fontBold);
        actions.add(btnOpen);
        actions.add(btnErrors);
        actions.add(btnTheme);
        actions.add(btnClear);

        header.add(brandBox, BorderLayout.WEST);
        header.add(actions, BorderLayout.EAST);
        root.add(header, BorderLayout.NORTH);

        btnOpen.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) { openFileDialog(); }
        });
        btnErrors.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) { showErrorDictionaryDialog(); }
        });
        btnTheme.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) {
                darkTheme = !darkTheme;
                applyPalette();
                applyThemeToTree(getContentPane());
                pktTable.repaint();
                flowTable.repaint();
                reasmTable.repaint();
                renderDiagnosticsTab();
            }
        });
        btnClear.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) { clearAll(); }
        });

        // Left Sidebar
        JPanel sidebar = new JPanel();
        sidebar.setLayout(new BoxLayout(sidebar, BoxLayout.Y_AXIS));
        sidebar.setBorder(new EmptyBorder(10, 10, 10, 10));

        // Protocols Block
        JPanel protoHeader = new JPanel(new BorderLayout());
        protoHeader.add(new JLabel("ПРОТОКОЛЫ В ДАМПЕ"), BorderLayout.WEST);
        JPanel protoBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 3, 0));
        JButton bAll = makeLinkButton("Все");
        JButton bSmsc = makeLinkButton("SMSC");
        JButton bNone = makeLinkButton("Сброс");
        protoBtns.add(bAll); protoBtns.add(bSmsc); protoBtns.add(bNone);
        protoHeader.add(protoBtns, BorderLayout.EAST);
        protoPanel.setLayout(new BoxLayout(protoPanel, BoxLayout.Y_AXIS));
        JScrollPane protoScroll = new JScrollPane(protoPanel);
        protoScroll.setPreferredSize(new Dimension(250, 150));
        protoScroll.setMaximumSize(new Dimension(320, 175));

        bAll.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) {
                selectedProtos.clear(); selectedProtos.addAll(protoCounts.keySet());
                renderProtocolCheckboxes(); applyFilters();
            }
        });
        bNone.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) {
                selectedProtos.clear(); renderProtocolCheckboxes(); applyFilters();
            }
        });
        bSmsc.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) {
                Set<String> smsc = new LinkedHashSet<String>(Arrays.asList("SMPP", "GSM MAP", "TCAP", "SCCP", "M3UA"));
                selectedProtos.clear();
                for (String p : protoCounts.keySet()) if (smsc.contains(p)) selectedProtos.add(p);
                renderProtocolCheckboxes(); applyFilters();
            }
        });

        sidebar.add(wrapSection(protoHeader, protoScroll));
        sidebar.add(Box.createVerticalStrut(10));

        // Filters Block
        JPanel fltBox = new JPanel();
        fltBox.setLayout(new BoxLayout(fltBox, BoxLayout.Y_AXIS));
        JPanel fltHead = new JPanel(new BorderLayout());
        fltHead.add(new JLabel("ФИЛЬТРЫ SMSC"), BorderLayout.WEST);
        JButton bReset = makeLinkButton("Сбросить всё");
        fltHead.add(bReset, BorderLayout.EAST);
        bReset.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) { resetFilters(); }
        });

        fltBox.add(makeFilterField("Отправитель (Source)", txtSrc, chkHlSrc));
        fltBox.add(Box.createVerticalStrut(6));
        fltBox.add(makeFilterField("Получатель (Recipient)", txtDst, chkHlDst));
        fltBox.add(Box.createVerticalStrut(6));
        fltBox.add(makeFilterField("Альфа-имя", txtAlpha, chkHlAlpha));
        fltBox.add(chkOnlyAlpha);
        fltBox.add(Box.createVerticalStrut(6));
        fltBox.add(makeFilterField("Поиск (текст / IP / код)", txtSearch, null));

        sidebar.add(wrapSection(fltHead, fltBox));
        sidebar.add(Box.createVerticalStrut(10));

        // Delays & Problems Block
        JPanel delBox = new JPanel();
        delBox.setLayout(new BoxLayout(delBox, BoxLayout.Y_AXIS));
        delBox.add(makeFilterField("Порог задержки (мс)", txtDelayMs, null));
        JPanel presets = new JPanel(new GridLayout(1, 4, 4, 0));
        for (final String ms : new String[] { "200", "500", "1000", "3000" }) {
            JButton pb = new JButton(ms);
            pb.setMargin(new java.awt.Insets(2, 2, 2, 2));
            pb.addActionListener(new ActionListener() {
                @Override public void actionPerformed(ActionEvent e) {
                    txtDelayMs.setText(ms);
                    reanalyzeDelays();
                }
            });
            presets.add(pb);
        }
        delBox.add(Box.createVerticalStrut(4));
        delBox.add(presets);
        delBox.add(Box.createVerticalStrut(6));
        delBox.add(chkOnlyDelayed);
        delBox.add(chkOnlyErrors);
        delBox.add(chkOnlyMulti);
        sidebar.add(wrapSection(new JLabel("ЗАДЕРЖКИ И ПРОБЛЕМЫ"), delBox));
        sidebar.add(Box.createVerticalGlue());

        JScrollPane sideScroll = new JScrollPane(sidebar);
        sideScroll.setPreferredSize(new Dimension(295, 0));
        sideScroll.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);

        // Main Area with Tabs
        JPanel mainArea = new JPanel(new BorderLayout());
        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 4));
        btnClearCustom.setVisible(false);
        btnClearCustom.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) {
                customIdFilter = null;
                btnClearCustom.setVisible(false);
                applyFilters();
            }
        });
        filterBar.add(lblFilterSummary);
        filterBar.add(btnClearCustom);
        mainArea.add(filterBar, BorderLayout.NORTH);

        // Tab 1: Packets
        pktTable.setRowHeight(24);
        pktTable.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
        pktTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        pktTable.setFont(fontMono);
        pktTable.setDefaultRenderer(Object.class, new PacketCellRenderer());
        int[] widths = { 54, 88, 78, 130, 130, 120, 120, 74, 340, 150 };
        for (int i = 0; i < widths.length; i++) pktTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);

        JPanel detailPane = new JPanel(new BorderLayout());
        JPanel detailSummary = new JPanel(new BorderLayout(8, 0));
        detailSummary.setBorder(new EmptyBorder(5, 8, 5, 8));
        detailSummary.add(lblDetailSummary, BorderLayout.WEST);
        JPanel detailBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 0));
        btnJumpFlow.setVisible(false);
        btnIsolateFlow.setVisible(false);
        btnJumpPair.setVisible(false);
        detailBtns.add(btnJumpFlow);
        detailBtns.add(btnIsolateFlow);
        detailBtns.add(btnJumpPair);
        detailSummary.add(detailBtns, BorderLayout.EAST);

        detailTree.setFont(fontMono);
        hexArea.setFont(fontMono);
        hexArea.setEditable(false);
        JSplitPane bottomSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(detailTree), new JScrollPane(hexArea));
        bottomSplit.setResizeWeight(0.55);
        detailPane.add(detailSummary, BorderLayout.NORTH);
        detailPane.add(bottomSplit, BorderLayout.CENTER);

        JSplitPane pktSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(pktTable), detailPane);
        pktSplit.setResizeWeight(0.66);

        // Tab 2: Flows
        JPanel flowsPanel = new JPanel(new BorderLayout());
        JPanel flowTool = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        txtFlowSearch.setPreferredSize(new Dimension(320, 26));
        flowTool.add(new JLabel("Поиск SMS:"));
        flowTool.add(txtFlowSearch);
        flowTool.add(chkFlowErr);
        flowTool.add(chkFlowDelay);
        flowTool.add(chkFlowInc);
        flowsPanel.add(flowTool, BorderLayout.NORTH);

        flowTable.setRowHeight(24);
        flowTable.setFont(fontMono);
        flowTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        flowTimelinePanel.setLayout(new BoxLayout(flowTimelinePanel, BoxLayout.Y_AXIS));
        flowTimelinePanel.setBorder(new EmptyBorder(10, 12, 10, 12));
        JSplitPane flowSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(flowTable), new JScrollPane(flowTimelinePanel));
        flowSplit.setResizeWeight(0.52);
        flowsPanel.add(flowSplit, BorderLayout.CENTER);

        // Tab 3: Diagnostics
        diagPanel.setLayout(new BoxLayout(diagPanel, BoxLayout.Y_AXIS));
        diagPanel.setBorder(new EmptyBorder(12, 14, 12, 14));

        // Tab 4: Reassembly
        reasmTable.setRowHeight(24);
        reasmTable.setFont(fontMono);
        reasmTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        reasmTextArea.setFont(fontMono);
        reasmTextArea.setEditable(false);
        reasmTextArea.setLineWrap(true);
        reasmTextArea.setWrapStyleWord(true);
        JSplitPane reasmSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(reasmTable), new JScrollPane(reasmTextArea));
        reasmSplit.setResizeWeight(0.6);

        // Tab 5: Stats
        statsArea.setFont(fontMono);
        statsArea.setEditable(false);

        tabs.addTab("📋 Пакеты (0)", pktSplit);
        tabs.addTab("🔍 Поиск и цепочки SMS (0)", flowsPanel);
        tabs.addTab("🩺 Задержки и аномалии (0)", new JScrollPane(diagPanel));
        tabs.addTab("🧩 Сборка SMS (0)", reasmSplit);
        tabs.addTab("📊 Статистика", new JScrollPane(statsArea));
        mainArea.add(tabs, BorderLayout.CENTER);

        JSplitPane mainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, sideScroll, mainArea);
        mainSplit.setDividerLocation(300);
        root.add(mainSplit, BorderLayout.CENTER);
    }

    private JButton makeLinkButton(String text) {
        JButton b = new JButton(text);
        b.setBorderPainted(false);
        b.setContentAreaFilled(false);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.setFont(fontSans);
        b.setMargin(new java.awt.Insets(1, 3, 1, 3));
        return b;
    }

    private JPanel wrapSection(Component header, Component body) {
        JPanel p = new JPanel(new BorderLayout(0, 6));
        p.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(borderCol),
            new EmptyBorder(8, 8, 8, 8)
        ));
        p.add(header, BorderLayout.NORTH);
        p.add(body, BorderLayout.CENTER);
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        return p;
    }

    private JPanel makeFilterField(String label, JTextField field, JCheckBox hlCheck) {
        JPanel p = new JPanel(new BorderLayout(0, 3));
        JPanel top = new JPanel(new BorderLayout());
        top.add(new JLabel(label), BorderLayout.WEST);
        if (hlCheck != null) top.add(hlCheck, BorderLayout.EAST);
        field.setFont(fontMono);
        field.setMaximumSize(new Dimension(Integer.MAX_VALUE, 26));
        p.add(top, BorderLayout.NORTH);
        p.add(field, BorderLayout.CENTER);
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        return p;
    }

    private void applyThemeToTree(Component c) {
        if (c instanceof JPanel || c instanceof JSplitPane || c instanceof JTabbedPane || c instanceof JScrollPane) {
            c.setBackground(bgCanvas);
            c.setForeground(textPrimary);
        }
        if (c instanceof JTextField || c instanceof JTextArea || c instanceof JTable || c instanceof JTree) {
            c.setBackground(bgSurface);
            c.setForeground(textPrimary);
        }
        if (c instanceof JLabel || c instanceof JCheckBox) {
            c.setForeground(textPrimary);
            if (c instanceof JCheckBox) c.setBackground(bgCanvas);
        }
        if (c instanceof java.awt.Container) {
            for (Component ch : ((java.awt.Container) c).getComponents()) {
                applyThemeToTree(ch);
            }
        }
    }

    private void wireEvents() {
        DocumentListener dl = new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { applyFilters(); }
            @Override public void removeUpdate(DocumentEvent e) { applyFilters(); }
            @Override public void changedUpdate(DocumentEvent e) { applyFilters(); }
        };
        txtSrc.getDocument().addDocumentListener(dl);
        txtDst.getDocument().addDocumentListener(dl);
        txtAlpha.getDocument().addDocumentListener(dl);
        txtSearch.getDocument().addDocumentListener(dl);

        ActionListener al = new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) { applyFilters(); }
        };
        chkHlSrc.addActionListener(al);
        chkHlDst.addActionListener(al);
        chkHlAlpha.addActionListener(al);
        chkOnlyAlpha.addActionListener(al);
        chkOnlyDelayed.addActionListener(al);
        chkOnlyErrors.addActionListener(al);
        chkOnlyMulti.addActionListener(al);

        txtDelayMs.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) { reanalyzeDelays(); }
        });

        pktTable.getSelectionModel().addListSelectionListener(new ListSelectionListener() {
            @Override public void valueChanged(ListSelectionEvent e) {
                if (e.getValueIsAdjusting()) return;
                int row = pktTable.getSelectedRow();
                if (row >= 0 && row < filteredPackets.size()) {
                    selectPacket(filteredPackets.get(row));
                }
            }
        });

        btnJumpFlow.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) {
                if (activeFlowId == null) return;
                for (int i = 0; i < filteredFlows.size(); i++) {
                    if (filteredFlows.get(i).id == activeFlowId) {
                        flowTable.setRowSelectionInterval(i, i);
                        renderFlowTimeline(filteredFlows.get(i));
                        break;
                    }
                }
                tabs.setSelectedIndex(1);
            }
        });

        btnIsolateFlow.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) {
                if (activeFlowId == null) return;
                for (SmscAnalyzer.MessageFlow f : allFlows) {
                    if (f.id == activeFlowId) {
                        Set<Integer> ids = new LinkedHashSet<Integer>();
                        for (CaptureParser.Packet p : f.pkts) ids.add(p.id);
                        customIdFilter = ids;
                        btnClearCustom.setVisible(true);
                        applyFilters();
                        break;
                    }
                }
            }
        });

        btnJumpPair.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) {
                if (selectedPacketId == null) return;
                CaptureParser.Packet cur = findPacketById(selectedPacketId);
                if (cur != null && cur.pairedPktId != null) {
                    jumpToPacketInTable(cur.pairedPktId);
                }
            }
        });

        DocumentListener flowDl = new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { applyFlowFilters(); }
            @Override public void removeUpdate(DocumentEvent e) { applyFlowFilters(); }
            @Override public void changedUpdate(DocumentEvent e) { applyFlowFilters(); }
        };
        txtFlowSearch.getDocument().addDocumentListener(flowDl);
        ActionListener flowAl = new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) { applyFlowFilters(); }
        };
        chkFlowErr.addActionListener(flowAl);
        chkFlowDelay.addActionListener(flowAl);
        chkFlowInc.addActionListener(flowAl);

        flowTable.getSelectionModel().addListSelectionListener(new ListSelectionListener() {
            @Override public void valueChanged(ListSelectionEvent e) {
                if (e.getValueIsAdjusting()) return;
                int row = flowTable.getSelectedRow();
                if (row >= 0 && row < filteredFlows.size()) {
                    renderFlowTimeline(filteredFlows.get(row));
                }
            }
        });

        reasmTable.getSelectionModel().addListSelectionListener(new ListSelectionListener() {
            @Override public void valueChanged(ListSelectionEvent e) {
                if (e.getValueIsAdjusting()) return;
                int row = reasmTable.getSelectedRow();
                if (row >= 0 && row < reassembledSms.size()) {
                    SmscAnalyzer.ReassembledSms s = reassembledSms.get(row);
                    StringBuilder sb = new StringBuilder();
                    sb.append("От: ").append(s.srcAddr).append("  →  Кому: ").append(s.dstAddr);
                    sb.append("  |  Ref=").append(s.ref).append("  |  Частей: ").append(s.total - s.missingCount).append("/").append(s.total).append("\n\n");
                    sb.append(s.fullText).append("\n\nЧасти:\n");
                    for (SmscAnalyzer.SmsPart pt : s.parts) {
                        if (pt.pkt != null) sb.append(String.format("  Часть %d: Pkt #%d (%s) %s\n", pt.partNum, pt.pkt.id, pt.pkt.timeStr, pt.pkt.errText));
                        else sb.append(String.format("  Часть %d: [ОТСУТСТВУЕТ]\n", pt.partNum));
                    }
                    reasmTextArea.setText(sb.toString());
                    reasmTextArea.setCaretPosition(0);
                }
            }
        });
    }

    private void installDropTarget() {
        new DropTarget(this, DnDConstants.ACTION_COPY, new java.awt.dnd.DropTargetAdapter() {
            @Override
            @SuppressWarnings("unchecked")
            public void drop(DropTargetDropEvent dtde) {
                try {
                    dtde.acceptDrop(DnDConstants.ACTION_COPY);
                    if (dtde.getTransferable().isDataFlavorSupported(DataFlavor.javaFileListFlavor)) {
                        List<File> files = (List<File>) dtde.getTransferable().getTransferData(DataFlavor.javaFileListFlavor);
                        if (files != null && !files.isEmpty()) {
                            loadDumpFile(files.get(0));
                        }
                    }
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(PcapIdeDesktop.this, "Ошибка Drag&Drop: " + ex.getMessage(), "Ошибка", JOptionPane.ERROR_MESSAGE);
                }
            }
        });
    }

    private void openFileDialog() {
        JFileChooser fc = new JFileChooser();
        fc.setDialogTitle("Выберите дамп (.pcap, .pcapng, .cap, .gz или без расширения)");
        fc.setAcceptAllFileFilterUsed(true);
        fc.addChoosableFileFilter(new FileNameExtensionFilter("Network Dumps (*.pcap, *.pcapng, *.cap, *.gz)", "pcap", "pcapng", "cap", "gz", "dmp"));
        fc.setFileFilter(fc.getAcceptAllFileFilter());
        if (fc.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            loadDumpFile(fc.getSelectedFile());
        }
    }

    private double getWarnMs() {
        try {
            return Math.max(10.0, Double.parseDouble(txtDelayMs.getText().trim()));
        } catch (NumberFormatException e) {
            return 500.0;
        }
    }

    private void loadDumpFile(final File file) {
        if (file == null || !file.isFile()) return;
        lblMeta.setText("⏳ Загрузка " + file.getName() + "...");

        SwingWorker<List<CaptureParser.Packet>, Void> worker = new SwingWorker<List<CaptureParser.Packet>, Void>() {
            long elapsedMs;
            @Override
            protected List<CaptureParser.Packet> doInBackground() throws Exception {
                long t0 = System.currentTimeMillis();
                List<CaptureParser.Packet> pkts = CaptureParser.parseFile(file.toPath());
                elapsedMs = System.currentTimeMillis() - t0;
                return pkts;
            }

            @Override
            protected void done() {
                try {
                    allPackets = get();
                    customIdFilter = null;
                    btnClearCustom.setVisible(false);
                    selectedPacketId = allPackets.isEmpty() ? null : allPackets.get(0).id;

                    protoCounts.clear();
                    for (CaptureParser.Packet p : allPackets) {
                        for (String pr : p.protocols) {
                            Integer c = protoCounts.get(pr);
                            protoCounts.put(pr, c == null ? 1 : c + 1);
                        }
                    }
                    selectedProtos.clear();
                    selectedProtos.addAll(protoCounts.keySet());

                    double warnMs = getWarnMs();
                    reassembledSms = SmscAnalyzer.buildSmsReassembly(allPackets);
                    diagnostics = SmscAnalyzer.analyzeDiagnostics(allPackets, reassembledSms, warnMs);
                    allFlows = SmscAnalyzer.buildMessageFlows(allPackets, warnMs);

                    lblMeta.setText(String.format("📄 %s  •  %.1f KB  •  %d пакетов (%d мс)",
                        file.getName(), file.length() / 1024.0, allPackets.size(), elapsedMs));

                    renderProtocolCheckboxes();
                    applyFilters();
                    applyFlowFilters();
                    renderDiagnosticsTab();
                    reasmModel.setRows(reassembledSms);
                    tabs.setTitleAt(3, "🧩 Сборка SMS (" + reassembledSms.size() + ")");
                    renderStatsTab();
                    if (!filteredPackets.isEmpty()) {
                        pktTable.setRowSelectionInterval(0, 0);
                    }
                } catch (Exception ex) {
                    lblMeta.setText("❌ Ошибка загрузки");
                    JOptionPane.showMessageDialog(PcapIdeDesktop.this,
                        "Не удалось открыть дамп:\n" + ex.getMessage(), "Ошибка", JOptionPane.ERROR_MESSAGE);
                }
            }
        };
        worker.execute();
    }

    private void reanalyzeDelays() {
        if (allPackets.isEmpty()) return;
        double warnMs = getWarnMs();
        diagnostics = SmscAnalyzer.analyzeDiagnostics(allPackets, reassembledSms, warnMs);
        allFlows = SmscAnalyzer.buildMessageFlows(allPackets, warnMs);
        renderDiagnosticsTab();
        applyFlowFilters();
        applyFilters();
    }

    private void renderProtocolCheckboxes() {
        protoPanel.removeAll();
        List<Map.Entry<String, Integer>> sorted = new ArrayList<Map.Entry<String, Integer>>(protoCounts.entrySet());
        Collections.sort(sorted, new Comparator<Map.Entry<String, Integer>>() {
            @Override public int compare(Map.Entry<String, Integer> a, Map.Entry<String, Integer> b) {
                return Integer.compare(b.getValue(), a.getValue());
            }
        });
        for (final Map.Entry<String, Integer> e : sorted) {
            final JCheckBox cb = new JCheckBox(e.getKey() + " (" + e.getValue() + ")", selectedProtos.contains(e.getKey()));
            cb.setForeground(textPrimary);
            cb.setBackground(bgCanvas);
            cb.addActionListener(new ActionListener() {
                @Override public void actionPerformed(ActionEvent ev) {
                    if (cb.isSelected()) selectedProtos.add(e.getKey());
                    else selectedProtos.remove(e.getKey());
                    applyFilters();
                }
            });
            protoPanel.add(cb);
        }
        protoPanel.revalidate();
        protoPanel.repaint();
    }

    private void resetFilters() {
        txtSrc.setText(""); txtDst.setText(""); txtAlpha.setText(""); txtSearch.setText("");
        chkOnlyAlpha.setSelected(false); chkOnlyDelayed.setSelected(false);
        chkOnlyErrors.setSelected(false); chkOnlyMulti.setSelected(false);
        customIdFilter = null;
        btnClearCustom.setVisible(false);
        selectedProtos.clear();
        selectedProtos.addAll(protoCounts.keySet());
        renderProtocolCheckboxes();
        applyFilters();
    }

    private void applyFilters() {
        String srcQ = txtSrc.getText().trim().toLowerCase();
        String dstQ = txtDst.getText().trim().toLowerCase();
        String alphaQ = txtAlpha.getText().trim().toLowerCase();
        String textQ = txtSearch.getText().trim().toLowerCase();
        double warnMs = getWarnMs();
        boolean onlyAlpha = chkOnlyAlpha.isSelected();
        boolean onlyDelayed = chkOnlyDelayed.isSelected();
        boolean onlyErrors = chkOnlyErrors.isSelected();
        boolean onlyMulti = chkOnlyMulti.isSelected();
        boolean useProto = selectedProtos.size() < protoCounts.size();

        List<CaptureParser.Packet> out = new ArrayList<CaptureParser.Packet>();
        for (CaptureParser.Packet p : allPackets) {
            if (customIdFilter != null && !customIdFilter.contains(p.id)) continue;
            if (useProto) {
                boolean ok = false;
                for (String pr : p.protocols) {
                    if (selectedProtos.contains(pr)) { ok = true; break; }
                }
                if (!ok) continue;
            }
            if (!srcQ.isEmpty() && !p.srcAddr.toLowerCase().contains(srcQ)) continue;
            if (!dstQ.isEmpty() && !p.dstAddr.toLowerCase().contains(dstQ)) continue;
            if (!alphaQ.isEmpty() && !(p.srcIsAlpha && p.srcAddr.toLowerCase().contains(alphaQ))) continue;
            if (onlyAlpha && !p.srcIsAlpha) continue;
            if (onlyDelayed && !((p.rttMs != null && p.rttMs >= warnMs) || p.isFirewallDelay || p.isTimeout)) continue;
            if (onlyErrors && !p.hasError) continue;
            if (onlyMulti && p.concat == null) continue;
            if (!textQ.isEmpty()) {
                String hay = (p.id + " " + p.appProto + " " + p.srcIp + ":" + p.srcPort + " " + p.dstIp + ":" + p.dstPort +
                    " " + p.srcAddr + " " + p.dstAddr + " " + p.info + " " + p.smsText + " " + p.errText + " " + p.errCode).toLowerCase();
                if (!hay.contains(textQ)) continue;
            }
            out.add(p);
        }
        filteredPackets = out;
        pktModel.setRows(out);
        tabs.setTitleAt(0, "📋 Пакеты (" + out.size() + ")");
        lblFilterSummary.setText("Показано " + out.size() + " из " + allPackets.size());
    }

    private void selectPacket(CaptureParser.Packet p) {
        selectedPacketId = p.id;
        activeFlowId = p.flowId;
        pktTable.repaint();

        StringBuilder sum = new StringBuilder();
        sum.append("Пакет #").append(p.id).append("  [").append(p.appProto).append("]");
        if (!p.srcAddr.isEmpty() || !p.dstAddr.isEmpty()) {
            sum.append("  ").append(p.srcAddr.isEmpty() ? "?" : p.srcAddr).append(" → ").append(p.dstAddr.isEmpty() ? "?" : p.dstAddr);
        }
        if (p.rttMs != null) sum.append("  |  RTT: ").append(fmtMs(p.rttMs));
        if (!p.delayHint.isEmpty()) sum.append("  |  ⚠ ").append(p.delayHint);
        else if (p.hasError) sum.append("  |  ❌ ").append(!p.errDesc.isEmpty() ? p.errDesc : p.errText);
        lblDetailSummary.setText(sum.toString());

        btnJumpPair.setVisible(p.pairedPktId != null);
        if (p.pairedPktId != null) btnJumpPair.setText("⇄ К паре (#" + p.pairedPktId + ")");
        btnJumpFlow.setVisible(p.flowId != null);
        btnIsolateFlow.setVisible(p.flowId != null);

        DefaultMutableTreeNode root = new DefaultMutableTreeNode("Frame #" + p.id + " (" + p.len + " байт, " + p.timeStr + ")");
        for (CaptureParser.Layer l : p.layers) {
            DefaultMutableTreeNode ln = new DefaultMutableTreeNode(l.name);
            for (Map.Entry<String, String> kv : l.fields.entrySet()) {
                ln.add(new DefaultMutableTreeNode(kv.getKey() + ": " + kv.getValue()));
            }
            root.add(ln);
        }
        detailTree.setModel(new DefaultTreeModel(root));
        for (int i = 0; i < detailTree.getRowCount(); i++) detailTree.expandRow(i);

        // Hex dump
        StringBuilder hex = new StringBuilder();
        byte[] raw = p.raw;
        for (int off = 0; off < raw.length; off += 16) {
            hex.append(String.format("%04x  ", off));
            StringBuilder ascii = new StringBuilder();
            for (int j = 0; j < 16; j++) {
                if (off + j < raw.length) {
                    int b = raw[off + j] & 0xFF;
                    hex.append(String.format("%02x ", b));
                    ascii.append((b >= 32 && b < 127) ? (char) b : '.');
                } else {
                    hex.append("   ");
                }
                if (j == 7) hex.append(' ');
            }
            hex.append(" ").append(ascii).append('\n');
        }
        hexArea.setText(hex.toString());
        hexArea.setCaretPosition(0);
    }

    private void applyFlowFilters() {
        String q = txtFlowSearch.getText().trim().toLowerCase();
        boolean errOnly = chkFlowErr.isSelected();
        boolean delOnly = chkFlowDelay.isSelected();
        boolean incOnly = chkFlowInc.isSelected();

        List<SmscAnalyzer.MessageFlow> out = new ArrayList<SmscAnalyzer.MessageFlow>();
        for (SmscAnalyzer.MessageFlow f : allFlows) {
            if (errOnly && !f.hasError) continue;
            if (delOnly && !f.hasDelay) continue;
            if (incOnly && f.isComplete) continue;
            if (!q.isEmpty()) {
                String hay = (f.srcAddr + " " + f.dstAddr + " " + f.text + " " + f.tids + " " + f.msgIds + " " + f.statusLabel).toLowerCase();
                if (!hay.contains(q)) continue;
            }
            out.add(f);
        }
        filteredFlows = out;
        flowModel.setRows(out);
        tabs.setTitleAt(1, "🔍 Поиск и цепочки SMS (" + out.size() + ")");
        if (!out.isEmpty()) {
            flowTable.setRowSelectionInterval(0, 0);
            renderFlowTimeline(out.get(0));
        } else {
            flowTimelinePanel.removeAll();
            flowTimelinePanel.revalidate();
            flowTimelinePanel.repaint();
        }
    }

    private void renderFlowTimeline(final SmscAnalyzer.MessageFlow f) {
        flowTimelinePanel.removeAll();
        JLabel hdr = new JLabel(String.format("[%s] %s → %s  |  %s  |  Общее время: %s",
            f.proto, f.srcAddr, f.dstAddr, f.statusLabel, fmtMs(f.durationMs)));
        hdr.setFont(new Font("Segoe UI", Font.BOLD, 14));
        hdr.setForeground(textPrimary);
        flowTimelinePanel.add(hdr);
        flowTimelinePanel.add(Box.createVerticalStrut(6));

        JButton btnFilter = new JButton("🔎 Показать эту цепочку в таблице (" + f.pkts.size() + " пакетов)");
        btnFilter.addActionListener(new ActionListener() {
            @Override public void actionPerformed(ActionEvent e) {
                Set<Integer> ids = new LinkedHashSet<Integer>();
                for (CaptureParser.Packet p : f.pkts) ids.add(p.id);
                customIdFilter = ids;
                btnClearCustom.setVisible(true);
                applyFilters();
                tabs.setSelectedIndex(0);
                jumpToPacketInTable(f.startPktId);
            }
        });
        flowTimelinePanel.add(btnFilter);
        flowTimelinePanel.add(Box.createVerticalStrut(8));

        if (!f.text.isEmpty()) {
            JTextArea ta = new JTextArea(f.text);
            ta.setEditable(false);
            ta.setLineWrap(true);
            ta.setWrapStyleWord(true);
            ta.setFont(fontMono);
            ta.setBackground(bgElevated);
            ta.setForeground(textPrimary);
            ta.setBorder(new EmptyBorder(8, 8, 8, 8));
            ta.setMaximumSize(new Dimension(Integer.MAX_VALUE, 120));
            flowTimelinePanel.add(ta);
            flowTimelinePanel.add(Box.createVerticalStrut(10));
        }

        double warnMs = getWarnMs();
        for (final SmscAnalyzer.FlowEvent ev : f.events) {
            final CaptureParser.Packet p = ev.pkt;
            String roleRu = "START".equals(ev.role) ? "▶ НАЧАЛО" : ("END".equals(ev.role) ? "■ ЗАВЕРШЕНИЕ" : "• ШАГ");
            JPanel card = new JPanel(new BorderLayout(8, 4));
            card.setBackground(bgSurface);
            Color leftColor = p.hasError ? colErr : ("START".equals(ev.role) ? colOk : ("END".equals(ev.role) ? colAlpha : colAccent));
            card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 4, 1, 1, leftColor),
                new EmptyBorder(6, 10, 6, 10)
            ));
            card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 68));
            JLabel top = new JLabel(roleRu + "  #" + p.id + "  " + p.info);
            top.setFont(fontBold);
            top.setForeground(textPrimary);
            JLabel right = new JLabel(String.format("+%s (шаг +%s)", fmtMs(ev.tFromStartMs), fmtMs(ev.tFromPrevMs)));
            right.setFont(fontMono);
            right.setForeground(ev.tFromPrevMs >= warnMs ? colWarn : textSecondary);
            JLabel sub = new JLabel(p.timeStr + "  •  " + p.srcIp + ":" + p.srcPort + " → " + p.dstIp + ":" + p.dstPort + (p.hasError ? "  •  " + p.errText : ""));
            sub.setFont(fontMono);
            sub.setForeground(p.hasError ? colErr : textSecondary);
            card.add(top, BorderLayout.CENTER);
            card.add(right, BorderLayout.EAST);
            card.add(sub, BorderLayout.SOUTH);
            card.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            card.addMouseListener(new MouseAdapter() {
                @Override public void mouseClicked(MouseEvent e) {
                    customIdFilter = null;
                    btnClearCustom.setVisible(false);
                    applyFilters();
                    tabs.setSelectedIndex(0);
                    jumpToPacketInTable(p.id);
                }
            });
            flowTimelinePanel.add(card);
            flowTimelinePanel.add(Box.createVerticalStrut(6));
        }

        flowTimelinePanel.revalidate();
        flowTimelinePanel.repaint();
    }

    private void renderDiagnosticsTab() {
        diagPanel.removeAll();
        tabs.setTitleAt(2, "🩺 Задержки и аномалии (" + diagnostics.findings.size() + ")");
        if (allPackets.isEmpty()) {
            diagPanel.revalidate(); diagPanel.repaint(); return;
        }

        JPanel kpiGrid = new JPanel(new GridLayout(1, 6, 8, 8));
        kpiGrid.setMaximumSize(new Dimension(Integer.MAX_VALUE, 76));
        kpiGrid.add(makeKpi("Транзакций", String.valueOf(diagnostics.matchedTx), textPrimary));
        kpiGrid.add(makeKpi("Медиана RTT", fmtMs(diagnostics.medianRtt), textPrimary));
        kpiGrid.add(makeKpi("Макс. RTT", fmtMs(diagnostics.maxRtt), diagnostics.maxRtt >= 1000 ? colErr : textPrimary));
        kpiGrid.add(makeKpi("Задержек", String.valueOf(diagnostics.delayedCount), diagnostics.delayedCount > 0 ? colWarn : colOk));
        kpiGrid.add(makeKpi("Без ответа", String.valueOf(diagnostics.timeoutCount), diagnostics.timeoutCount > 0 ? colErr : colOk));
        kpiGrid.add(makeKpi("Ошибок", String.valueOf(diagnostics.totalErrors), diagnostics.totalErrors > 0 ? colErr : colOk));
        diagPanel.add(kpiGrid);
        diagPanel.add(Box.createVerticalStrut(12));

        if (diagnostics.findings.isEmpty()) {
            JLabel okLbl = new JLabel("✅ Аномалий и критических задержек не обнаружено.");
            okLbl.setFont(fontBold); okLbl.setForeground(colOk);
            diagPanel.add(okLbl);
        } else {
            for (final SmscAnalyzer.Finding f : diagnostics.findings) {
                JPanel card = new JPanel(new BorderLayout(8, 6));
                card.setBackground(bgSurface);
                Color sevCol = "crit".equals(f.severity) ? colErr : ("warn".equals(f.severity) ? colWarn : colAccent);
                card.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(1, 4, 1, 1, sevCol),
                    new EmptyBorder(10, 12, 10, 12)
                ));
                JPanel head = new JPanel(new BorderLayout());
                head.setBackground(bgSurface);
                JLabel t = new JLabel("[" + f.count + "] " + f.title);
                t.setFont(new Font("Segoe UI", Font.BOLD, 13));
                t.setForeground(textPrimary);
                JButton bShow = new JButton("🔎 Показать в дампе");
                bShow.addActionListener(new ActionListener() {
                    @Override public void actionPerformed(ActionEvent e) {
                        customIdFilter = new LinkedHashSet<Integer>(f.pktIds);
                        btnClearCustom.setVisible(true);
                        applyFilters();
                        tabs.setSelectedIndex(0);
                    }
                });
                head.add(t, BorderLayout.WEST);
                head.add(bShow, BorderLayout.EAST);

                JLabel desc = new JLabel("<html>" + f.desc + "</html>");
                desc.setForeground(textSecondary);

                JPanel samples = new JPanel();
                samples.setLayout(new BoxLayout(samples, BoxLayout.Y_AXIS));
                samples.setBackground(bgElevated);
                samples.setBorder(new EmptyBorder(6, 8, 6, 8));
                for (final SmscAnalyzer.SampleRef s : f.samples) {
                    JLabel row = new JLabel(s.left + "   →   " + s.right);
                    row.setFont(fontMono);
                    row.setForeground(textPrimary);
                    row.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
                    row.addMouseListener(new MouseAdapter() {
                        @Override public void mouseClicked(MouseEvent e) {
                            customIdFilter = null; btnClearCustom.setVisible(false);
                            applyFilters(); tabs.setSelectedIndex(0); jumpToPacketInTable(s.pktId);
                        }
                    });
                    samples.add(row);
                }

                card.add(head, BorderLayout.NORTH);
                card.add(desc, BorderLayout.CENTER);
                card.add(samples, BorderLayout.SOUTH);
                card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 220));
                diagPanel.add(card);
                diagPanel.add(Box.createVerticalStrut(10));
            }
        }
        diagPanel.revalidate();
        diagPanel.repaint();
    }

    private JPanel makeKpi(String title, String value, Color valColor) {
        JPanel p = new JPanel(new BorderLayout(0, 4));
        p.setBackground(bgSurface);
        p.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(borderCol), new EmptyBorder(8, 10, 8, 10)));
        JLabel l = new JLabel(title); l.setForeground(textSecondary);
        JLabel v = new JLabel(value); v.setFont(new Font("Consolas", Font.BOLD, 17)); v.setForeground(valColor);
        p.add(l, BorderLayout.NORTH);
        p.add(v, BorderLayout.CENTER);
        return p;
    }

    private void renderStatsTab() {
        if (allPackets.isEmpty()) { statsArea.setText(""); return; }
        Map<String, Integer> errCounts = new LinkedHashMap<String, Integer>();
        Map<String, Integer> srcCounts = new LinkedHashMap<String, Integer>();
        Map<String, Integer> dstCounts = new LinkedHashMap<String, Integer>();
        for (CaptureParser.Packet p : allPackets) {
            if (p.hasError) {
                String k = p.errText + " — " + p.errDesc;
                Integer c = errCounts.get(k); errCounts.put(k, c == null ? 1 : c + 1);
            }
            if (!p.srcAddr.isEmpty()) {
                Integer c = srcCounts.get(p.srcAddr); srcCounts.put(p.srcAddr, c == null ? 1 : c + 1);
            }
            if (!p.dstAddr.isEmpty()) {
                Integer c = dstCounts.get(p.dstAddr); dstCounts.put(p.dstAddr, c == null ? 1 : c + 1);
            }
        }
        StringBuilder sb = new StringBuilder();
        sb.append("=== ПРОТОКОЛЫ ===\n");
        appendTop(sb, protoCounts, 20);
        sb.append("\n=== ОШИБКИ ===\n");
        if (errCounts.isEmpty()) sb.append("  Ошибок не найдено\n"); else appendTop(sb, errCounts, 25);
        sb.append("\n=== ТОП ОТПРАВИТЕЛЕЙ / АЛЬФА-ИМЁН ===\n");
        appendTop(sb, srcCounts, 20);
        sb.append("\n=== ТОП ПОЛУЧАТЕЛЕЙ ===\n");
        appendTop(sb, dstCounts, 20);
        statsArea.setText(sb.toString());
        statsArea.setCaretPosition(0);
    }

    private void appendTop(StringBuilder sb, Map<String, Integer> map, int limit) {
        List<Map.Entry<String, Integer>> list = new ArrayList<Map.Entry<String, Integer>>(map.entrySet());
        Collections.sort(list, new Comparator<Map.Entry<String, Integer>>() {
            @Override public int compare(Map.Entry<String, Integer> a, Map.Entry<String, Integer> b) {
                return Integer.compare(b.getValue(), a.getValue());
            }
        });
        for (int i = 0; i < Math.min(limit, list.size()); i++) {
            Map.Entry<String, Integer> e = list.get(i);
            sb.append(String.format("  %-45s %d\n", e.getKey(), e.getValue()));
        }
    }

    private void showErrorDictionaryDialog() {
        final JDialog dlg = new JDialog(this, "Справочник кодов ошибок SMPP, SMSC и GSM MAP (CDR_IDE)", true);
        dlg.setSize(900, 620);
        dlg.setLocationRelativeTo(this);
        JPanel p = new JPanel(new BorderLayout(8, 8));
        p.setBorder(new EmptyBorder(10, 10, 10, 10));
        final JTextField qField = new JTextField();
        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.add(new JLabel("Поиск (код / имя / описание):"), BorderLayout.WEST);
        top.add(qField, BorderLayout.CENTER);
        p.add(top, BorderLayout.NORTH);

        final JTextArea area = new JTextArea();
        area.setFont(fontMono);
        area.setEditable(false);
        p.add(new JScrollPane(area), BorderLayout.CENTER);

        Runnable refresh = new Runnable() {
            @Override public void run() {
                String q = qField.getText().trim().toLowerCase();
                StringBuilder sb = new StringBuilder();
                for (ErrorDictionary.ErrInfo info : ErrorDictionary.SMPP_ERRORS.values()) {
                    String line = String.format("[SMPP]     %-6d %-28s %s — %s\n", info.codeNum, info.symbol, info.name, info.desc);
                    if (q.isEmpty() || line.toLowerCase().contains(q)) sb.append(line);
                }
                for (ErrorDictionary.ErrInfo info : ErrorDictionary.GSM_MAP_ERRORS.values()) {
                    String line = String.format("[MAP/SMSC] %-6d %-32s %s\n", info.codeNum, info.symbol, info.desc);
                    if (q.isEmpty() || line.toLowerCase().contains(q)) sb.append(line);
                }
                area.setText(sb.toString());
                area.setCaretPosition(0);
            }
        };
        refresh.run();
        qField.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { refresh.run(); }
            @Override public void removeUpdate(DocumentEvent e) { refresh.run(); }
            @Override public void changedUpdate(DocumentEvent e) { refresh.run(); }
        });
        dlg.setContentPane(p);
        dlg.setVisible(true);
    }

    private void jumpToPacketInTable(int pktId) {
        for (int i = 0; i < filteredPackets.size(); i++) {
            if (filteredPackets.get(i).id == pktId) {
                pktTable.setRowSelectionInterval(i, i);
                pktTable.scrollRectToVisible(pktTable.getCellRect(i, 0, true));
                return;
            }
        }
    }

    private CaptureParser.Packet findPacketById(int id) {
        for (CaptureParser.Packet p : allPackets) if (p.id == id) return p;
        return null;
    }

    private void clearAll() {
        allPackets.clear(); filteredPackets.clear(); reassembledSms.clear(); allFlows.clear(); filteredFlows.clear();
        diagnostics = new SmscAnalyzer.DiagnosticsReport();
        protoCounts.clear(); selectedProtos.clear(); customIdFilter = null; selectedPacketId = null; activeFlowId = null;
        btnClearCustom.setVisible(false);
        lblMeta.setText("Память очищена");
        lblFilterSummary.setText("");
        lblDetailSummary.setText("Выберите пакет в таблице для просмотра деталей");
        pktModel.setRows(Collections.<CaptureParser.Packet>emptyList());
        flowModel.setRows(Collections.<SmscAnalyzer.MessageFlow>emptyList());
        reasmModel.setRows(Collections.<SmscAnalyzer.ReassembledSms>emptyList());
        detailTree.setModel(new DefaultTreeModel(new DefaultMutableTreeNode("Нет данных")));
        hexArea.setText(""); reasmTextArea.setText(""); statsArea.setText("");
        flowTimelinePanel.removeAll(); flowTimelinePanel.revalidate(); flowTimelinePanel.repaint();
        diagPanel.removeAll(); diagPanel.revalidate(); diagPanel.repaint();
        protoPanel.removeAll(); protoPanel.revalidate(); protoPanel.repaint();
        tabs.setTitleAt(0, "📋 Пакеты (0)");
        tabs.setTitleAt(1, "🔍 Поиск и цепочки SMS (0)");
        tabs.setTitleAt(2, "🩺 Задержки и аномалии (0)");
        tabs.setTitleAt(3, "🧩 Сборка SMS (0)");
    }

    private static String fmtMs(double ms) {
        return ms >= 1000.0 ? String.format("%.2f с", ms / 1000.0) : String.format("%.0f мс", ms);
    }

    // Table Models & Renderer
    private final class PacketTableModel extends AbstractTableModel {
        private final String[] cols = { "#", "Время", "Протокол", "Откуда", "Куда", "Отправитель", "Получатель", "Δt (RTT)", "Операция / Детали", "Статус" };
        private List<CaptureParser.Packet> rows = Collections.emptyList();
        public void setRows(List<CaptureParser.Packet> r) { rows = r; fireTableDataChanged(); }
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Object getValueAt(int r, int c) {
            CaptureParser.Packet p = rows.get(r);
            switch (c) {
                case 0: return p.id;
                case 1: return p.timeStr;
                case 2: return p.appProto;
                case 3: return p.srcPort > 0 ? (p.srcIp + ":" + p.srcPort) : p.srcIp;
                case 4: return p.dstPort > 0 ? (p.dstIp + ":" + p.dstPort) : p.dstIp;
                case 5: return p.srcAddr.isEmpty() ? "—" : p.srcAddr;
                case 6: return p.dstAddr.isEmpty() ? "—" : p.dstAddr;
                case 7:
                    if (p.isTimeout) return "нет ответа";
                    if (p.isFirewallDelay) return "FW delay";
                    return p.rttMs != null ? fmtMs(p.rttMs) : "—";
                case 8:
                    StringBuilder sb = new StringBuilder();
                    if (activeFlowId != null && activeFlowId.equals(p.flowId)) {
                        sb.append("START".equals(p.flowRole) ? "[▶ НАЧАЛО] " : ("END".equals(p.flowRole) ? "[■ КОНЕЦ] " : "[• ШАГ] "));
                    }
                    if (p.concat != null) sb.append("[").append(p.concat.part).append("/").append(p.concat.total).append("] ");
                    sb.append(p.info);
                    return sb.toString();
                case 9: return p.hasError ? p.errText : p.statusText;
                default: return "";
            }
        }
    }

    private final class PacketCellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int col) {
            Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, col);
            if (row < 0 || row >= filteredPackets.size()) return c;
            CaptureParser.Packet p = filteredPackets.get(row);
            double warnMs = getWarnMs();
            boolean delayed = (p.rttMs != null && p.rttMs >= warnMs) || p.isFirewallDelay || p.isTimeout;
            boolean inFlow = activeFlowId != null && activeFlowId.equals(p.flowId);
            String sQ = chkHlSrc.isSelected() ? txtSrc.getText().trim().toLowerCase() : "";
            String dQ = chkHlDst.isSelected() ? txtDst.getText().trim().toLowerCase() : "";
            String aQ = chkHlAlpha.isSelected() ? txtAlpha.getText().trim().toLowerCase() : "";
            boolean hlMatch = (!sQ.isEmpty() && p.srcAddr.toLowerCase().contains(sQ)) ||
                              (!dQ.isEmpty() && p.dstAddr.toLowerCase().contains(dQ)) ||
                              (!aQ.isEmpty() && p.srcIsAlpha && p.srcAddr.toLowerCase().contains(aQ));

            if (isSelected) {
                c.setBackground(bgSelected);
                c.setForeground(textPrimary);
            } else if (p.hasError) {
                c.setBackground(rowErrBg);
                c.setForeground(col == 9 ? colErr : textPrimary);
            } else if (delayed) {
                c.setBackground(rowDelayBg);
                c.setForeground(col == 7 ? colWarn : textPrimary);
            } else if (inFlow) {
                c.setBackground(rowFlowBg);
                c.setForeground(textPrimary);
            } else if (hlMatch) {
                c.setBackground(rowMatchBg);
                c.setForeground(textPrimary);
            } else {
                c.setBackground(bgSurface);
                if (col == 5 && p.srcIsAlpha) c.setForeground(colAlpha);
                else if (col == 9 && !p.statusText.isEmpty()) c.setForeground(colOk);
                else if (col == 0 || col == 1) c.setForeground(textSecondary);
                else c.setForeground(textPrimary);
            }
            return c;
        }
    }

    private static final class FlowTableModel extends AbstractTableModel {
        private final String[] cols = { "Протокол", "Отправитель", "Получатель", "Начало → Конец", "Событий", "Длительность", "Статус" };
        private List<SmscAnalyzer.MessageFlow> rows = Collections.emptyList();
        public void setRows(List<SmscAnalyzer.MessageFlow> r) { rows = r; fireTableDataChanged(); }
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Object getValueAt(int r, int c) {
            SmscAnalyzer.MessageFlow f = rows.get(r);
            switch (c) {
                case 0: return f.proto;
                case 1: return f.srcAddr;
                case 2: return f.dstAddr;
                case 3: return "#" + f.startPktId + " → #" + f.endPktId;
                case 4: return f.events.size();
                case 5: return fmtMs(f.durationMs);
                case 6: return f.statusLabel;
                default: return "";
            }
        }
    }

    private static final class ReasmTableModel extends AbstractTableModel {
        private final String[] cols = { "Протокол", "Отправитель", "Получатель", "Ref", "Части", "Статус", "Текст (превью)" };
        private List<SmscAnalyzer.ReassembledSms> rows = Collections.emptyList();
        public void setRows(List<SmscAnalyzer.ReassembledSms> r) { rows = r; fireTableDataChanged(); }
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Object getValueAt(int r, int c) {
            SmscAnalyzer.ReassembledSms s = rows.get(r);
            switch (c) {
                case 0: return s.proto;
                case 1: return s.srcAddr;
                case 2: return s.dstAddr;
                case 3: return s.ref;
                case 4: return (s.total - s.missingCount) + "/" + s.total;
                case 5: return s.complete ? "Собрано" : "Неполное";
                case 6: return s.fullText.length() > 70 ? s.fullText.substring(0, 70) + "..." : s.fullText;
                default: return "";
            }
        }
    }

    public static void main(final String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {}
        SwingUtilities.invokeLater(new Runnable() {
            @Override public void run() {
                Path init = (args.length > 0 && args[0] != null && !args[0].trim().isEmpty())
                    ? Paths.get(args[0]).toAbsolutePath() : null;
                new PcapIdeDesktop(init).setVisible(true);
            }
        });
    }
}
