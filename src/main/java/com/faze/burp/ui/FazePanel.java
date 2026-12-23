package com.faze.burp.ui;

import com.faze.burp.api.Credentials;
import com.faze.burp.api.FazeApiClient;
import com.faze.burp.auth.SessionInfo;
import com.faze.burp.auth.SessionManager;
import com.faze.burp.capture.MemoryBudget;
import com.faze.burp.scope.ScopeAsset;
import com.faze.burp.settings.BuildInfo;
import com.faze.burp.settings.Settings;
import com.faze.burp.sync.CaptureQueue;
import com.faze.burp.sync.TrafficLog;
import com.faze.burp.ui.theme.Palette;
import com.faze.burp.ui.theme.ThemeManager;
import com.faze.burp.ui.theme.ThemeMode;
import com.faze.burp.update.ReleaseOffer;
import com.faze.burp.update.UpdateChecker;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JToggleButton;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.net.URI;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

/** The FAZE suite tab. All Swing work happens on the EDT; network calls run on {@code background}. */
public final class FazePanel extends JPanel {

    static final String ROLE = "faze.role";
    private static final String ICON = "faze.icon";
    /** Body text size; headings are larger and bold. */
    private static final float BODY = 13f;
    private static final String CARD_LOGIN = "login";
    private static final String CARD_MAIN = "main";

    public record LoginRequest(URI baseUrl, Credentials credentials) {
    }

    private final SessionManager sessions;
    private final Settings settings;
    private final ThemeManager theme;
    private final TrafficLog log;
    private final CaptureQueue queue;
    private final MemoryBudget budget;
    private final AtomicBoolean capturing;
    private final Function<LoginRequest, FazeApiClient> clientFactory;
    private final ExecutorService background;
    private final Runnable onLogout;

    private final CardLayout cards = new CardLayout();
    private final JPanel body = new JPanel(cards);
    private final JLabel statusChip = new Flat.Pill("Disconnected");
    private final JLabel versionLabel = new JLabel("Version " + BuildInfo.version());
    final JLabel updateLabel = new JLabel(" ");
    private final JButton checkUpdateButton = new Flat.Button("Check for updates");
    /** In the header, so it is reachable before login too. Hidden unless a newer version exists. */
    final JButton updateButton = new Flat.Button("");
    private final UpdateChecker updates;
    private ReleaseOffer offered;

    private final JTextField baseUrlField = new JTextField(32);
    private final JPasswordField apiKeyField = new JPasswordField(32);
    private final JPasswordField clientTokenField = new JPasswordField(32);
    private final JTextField artUuidField = new JTextField(32);
    private final JButton connectButton = new Flat.Button("Connect");
    private final JLabel loginMessage = new JLabel(" ");

    private final JLabel artLabel = new JLabel();
    private final JLabel countersLabel = new JLabel();
    private final JToggleButton captureToggle = new Flat.Toggle("Start capture");
    private JScrollPane trafficScroll;
    private final javax.swing.JCheckBox webSocketBox = new javax.swing.JCheckBox("Capture WebSocket");
    private final AtomicBoolean webSockets;
    private final JButton logoutButton = new Flat.Button("Log out");
    private final TrafficTableModel trafficModel = new TrafficTableModel();
    private final DefaultTableModel assetsModel = new DefaultTableModel(new Object[]{"ID", "Asset", "Protocol", "Type"}, 0) {
        @Override
        public boolean isCellEditable(int row, int column) {
            return false;
        }
    };
    private final JTextArea excludeArea = new JTextArea(4, 40);
    private final Timer timer;
    private long shownVersion = -1;
    private String shownScopeVersion;
    /** Capture and the update check start only when a login connects, never on the refresh every minute. */
    private boolean connected;

    public FazePanel(SessionManager sessions, Settings settings, ThemeManager theme, TrafficLog log,
                     CaptureQueue queue, MemoryBudget budget, AtomicBoolean capturing, AtomicBoolean webSockets,
                     Function<LoginRequest, FazeApiClient> clientFactory, ExecutorService background,
                     Runnable onLogout, String extensionFile) {
        super(new BorderLayout());
        this.sessions = sessions;
        this.settings = settings;
        this.theme = theme;
        this.log = log;
        this.queue = queue;
        this.budget = budget;
        this.capturing = capturing;
        this.webSockets = webSockets;
        this.clientFactory = clientFactory;
        this.background = background;
        this.onLogout = onLogout;
        this.updates = new UpdateChecker(extensionFile, view -> SwingUtilities.invokeLater(() -> showUpdate(view)));

        add(buildHeader(), BorderLayout.NORTH);
        body.add(buildLogin(), CARD_LOGIN);
        body.add(buildMain(), CARD_MAIN);
        add(body, BorderLayout.CENTER);
        for (JLabel l : new JLabel[]{statusChip, loginMessage, artLabel, countersLabel, versionLabel, updateLabel}) {
            plainText(l);
        }

        sessions.addListener(status -> SwingUtilities.invokeLater(() -> onStatus(status)));
        theme.addListener(p -> SwingUtilities.invokeLater(() -> applyPalette(p)));
        applyPalette(theme.palette());

        timer = new Timer(500, e -> tick());
        timer.start();
        updates.start();
    }

    /** Extension unload: stop the UI timer, the update check, and forget any typed secret. */
    public void dispose() {
        timer.stop();
        updates.stop();
        clearCredentialFields();
    }

    /** The three login values are one credential; none of them stays in the form after logout or unload. */
    private void clearCredentialFields() {
        apiKeyField.setText("");
        clientTokenField.setText("");
        artUuidField.setText("");
    }

    private JComponent buildHeader() {
        JPanel header = new JPanel(new BorderLayout());
        header.setBorder(BorderFactory.createEmptyBorder(10, 16, 10, 16));
        JLabel title = new JLabel("FAZE");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 18f));
        JPanel names = new JPanel();
        names.setLayout(new BoxLayout(names, BoxLayout.Y_AXIS));
        names.add(title);
        versionLabel.setFont(versionLabel.getFont().deriveFont(12f));
        names.add(versionLabel);
        updateLabel.setFont(updateLabel.getFont().deriveFont(12f));
        names.add(updateLabel);
        header.add(names, BorderLayout.WEST);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        updateButton.putClientProperty(ROLE, "primary");
        updateButton.setBorder(new javax.swing.border.EmptyBorder(6, 14, 6, 14));
        updateButton.setVisible(false);
        updateButton.addActionListener(e -> confirmDownload());
        right.add(updateButton);
        statusChip.putClientProperty(ROLE, "chip-warning");
        right.add(statusChip);
        ThemeMode[] modes = ThemeMode.values();
        JButton themeButton = new Flat.Button("");
        themeButton.putClientProperty(ROLE, "ghost");
        themeButton.setBorder(new javax.swing.border.EmptyBorder(6, 9, 6, 9));
        Runnable showMode = () -> {
            ThemeMode m = theme.mode();
            themeButton.setIcon(new Flat.Glyph(m == ThemeMode.DARK ? Flat.Kind.MOON
                    : m == ThemeMode.LIGHT ? Flat.Kind.SUN : Flat.Kind.MONITOR, 18));
            themeButton.setToolTipText("Theme: " + m + " (click to change)");
        };
        showMode.run();
        themeButton.addActionListener(e -> {
            ThemeMode next = modes[(theme.mode().ordinal() + 1) % modes.length];
            settings.setTheme(next);
            theme.setMode(next);
            showMode.run();
        });
        right.add(themeButton);
        header.add(right, BorderLayout.EAST);
        return header;
    }

    private JComponent buildLogin() {
        JPanel card = new JPanel(new GridBagLayout());
        card.putClientProperty(ROLE, "card");
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0;
        c.weightx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.anchor = GridBagConstraints.WEST;

        JLabel heading = new JLabel("Sign in to your workspace");
        heading.setFont(heading.getFont().deriveFont(Font.BOLD, 22f));
        c.gridy = 0;
        card.add(heading, c);
        JLabel hint = secondary(new JLabel("All three values are required. Nothing is saved."));
        c.gridy++;
        c.insets = new Insets(6, 0, 20, 0);
        card.add(hint, c);

        baseUrlField.setText(settings.baseUrl());
        if (BuildInfo.customApiUrlAllowed()) {
            field(card, c, "FAZE API URL", baseUrlField, Flat.Kind.GLOBE);
        }
        field(card, c, "API KEY", apiKeyField, Flat.Kind.KEY);
        field(card, c, "CLIENT TOKEN", clientTokenField, Flat.Kind.TOKEN);
        field(card, c, "ART UUID", artUuidField, Flat.Kind.ART);

        connectButton.putClientProperty(ROLE, "primary");
        connectButton.addActionListener(e -> connect());
        c.gridy++;
        c.insets = new Insets(10, 0, 0, 0);
        c.ipady = 12;
        card.add(connectButton, c);
        c.ipady = 0;
        loginMessage.putClientProperty(ROLE, "error-text");
        c.gridy++;
        c.insets = new Insets(8, 0, 0, 0);
        card.add(loginMessage, c);

        JPanel wrap = new JPanel(new GridBagLayout());
        GridBagConstraints w = new GridBagConstraints();
        w.insets = new Insets(24, 16, 16, 16);
        w.anchor = GridBagConstraints.CENTER;
        w.weightx = 1;
        w.weighty = 1;
        wrap.add(card, w);
        return new JScrollPane(wrap);
    }

    /** Small caps label above a full-width field, like the web sign-in form. */
    private static void field(JPanel card, GridBagConstraints c, String label, JComponent field,
                              Flat.Kind icon) {
        field.putClientProperty(ICON, new Flat.Glyph(icon, 16));
        JLabel l = secondary(new JLabel(label));
        l.setFont(l.getFont().deriveFont(Font.BOLD, 11.5f));
        c.gridy++;
        c.insets = new Insets(12, 0, 5, 0);
        card.add(l, c);
        if (field instanceof JTextField tf) {
            tf.setColumns(40);
        }
        c.gridy++;
        c.insets = new Insets(0, 0, 0, 0);
        if (field instanceof javax.swing.JPasswordField pf) {
            char echo = pf.getEchoChar();
            JButton eye = new Flat.Button("");
            eye.putClientProperty(ROLE, "ghost");
            eye.setIcon(new Flat.Glyph(Flat.Kind.EYE, 18));
            eye.setBorder(new javax.swing.border.EmptyBorder(8, 12, 8, 12));
            eye.setToolTipText("Show or hide");
            eye.addActionListener(e -> {
                boolean hidden = pf.getEchoChar() != 0;
                pf.setEchoChar(hidden ? (char) 0 : echo);
                eye.setIcon(new Flat.Glyph(hidden ? Flat.Kind.EYE_OFF : Flat.Kind.EYE, 18));
            });
            JPanel line = new JPanel(new BorderLayout(6, 0));
            line.putClientProperty(ROLE, "transparent");
            line.add(pf, BorderLayout.CENTER);
            line.add(eye, BorderLayout.EAST);
            card.add(line, c);
        } else {
            card.add(field, c);
        }
    }
    private JComponent buildMain() {
        JPanel main = new JPanel(new BorderLayout());

        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top, BoxLayout.X_AXIS));
        top.setBorder(BorderFactory.createEmptyBorder(8, 16, 8, 16));
        artLabel.setFont(artLabel.getFont().deriveFont(Font.BOLD, 14f));
        top.add(artLabel);
        top.add(Box.createHorizontalStrut(16));
        top.add(secondary(countersLabel));
        top.add(Box.createHorizontalGlue());
        webSocketBox.setIcon(new Flat.CheckIcon());
        webSocketBox.setFocusPainted(false);
        webSocketBox.setSelected(webSockets.get());
        webSocketBox.setToolTipText("Also capture Proxy WebSocket messages (in-scope hosts only)");
        webSocketBox.addActionListener(e -> {
            webSockets.set(webSocketBox.isSelected());
            settings.setCaptureWebSockets(webSocketBox.isSelected());
        });
        top.add(webSocketBox);
        top.add(Box.createHorizontalStrut(12));
        captureToggle.putClientProperty(ROLE, "start");
        captureToggle.addActionListener(e -> setCapturing(captureToggle.isSelected()));
        top.add(captureToggle);
        top.add(Box.createHorizontalStrut(8));
        logoutButton.putClientProperty(ROLE, "ghost");
        logoutButton.addActionListener(e -> logout("Logged out."));
        top.add(logoutButton);
        main.add(top, BorderLayout.NORTH);

        JTabbedPane tabs = new Flat.Tabs();
        JTable traffic = plainText(new JTable(trafficModel));
        traffic.setRowHeight(26);
        traffic.setShowVerticalLines(false);
        traffic.setIntercellSpacing(new java.awt.Dimension(0, 1));
        int[] widths = {90, 90, 110, 520, 100, 110, 160};
        for (int i = 0; i < widths.length; i++) {
            traffic.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
        trafficScroll = new JScrollPane(traffic);
        trafficScroll.setVerticalScrollBarPolicy(JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED);
        trafficScroll.getVerticalScrollBar().setUnitIncrement(18);
        tabs.addTab("Traffic", HeaderFilters.install(traffic, trafficScroll));

        JTable assetsTable = plainText(new JTable(assetsModel));
        assetsTable.setRowHeight(26);
        assetsTable.setShowVerticalLines(false);
        JScrollPane assetsScroll = new JScrollPane(assetsTable);
        JPanel assets = new JPanel(new BorderLayout());
        assets.add(HeaderFilters.install(assetsTable, assetsScroll), BorderLayout.CENTER);
        JPanel excl = new JPanel(new BorderLayout());
        excl.setBorder(BorderFactory.createEmptyBorder(8, 0, 0, 0));
        excl.add(secondary(new JLabel("Excluded (never captured):")), BorderLayout.NORTH);
        excludeArea.setEditable(false);
        excl.add(new JScrollPane(excludeArea), BorderLayout.CENTER);
        assets.add(excl, BorderLayout.SOUTH);
        tabs.addTab("Assets", assets);

        JTextArea about = new JTextArea(String.join("\n",
                "Only Proxy, Repeater and Scanner traffic to this ART's assets is captured. Intruder is never captured.",
                "Traffic is observed only: requests are never modified, blocked or replayed.",
                "Only the request and the response status code are uploaded. HTTP response headers and bodies are never read.",
                "Cookie, Authorization, API-key and similar headers are removed before upload. Request bodies are cut at 64 KiB but not scrubbed, so they may still contain secrets.",
                "FAZE re-checks every record against the ART scope and stores accepted records for 30 days.",
                "A request already captured in this login is not sent again when only query or body values change.",
                "Credentials stay in memory and are discarded on log out, unload or Burp exit.",
                "A newer release is downloaded only after you confirm. The running JAR is left in place until you load the new file."));
        about.setEditable(false);
        about.setLineWrap(true);
        about.setWrapStyleWord(true);
        about.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        JPanel aboutPage = new JPanel(new BorderLayout());
        aboutPage.add(new JScrollPane(about), BorderLayout.CENTER);
        JPanel updateBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 8));
        checkUpdateButton.putClientProperty(ROLE, "ghost");
        checkUpdateButton.addActionListener(e -> updates.checkNow());
        updateBar.add(checkUpdateButton);
        aboutPage.add(updateBar, BorderLayout.SOUTH);
        tabs.addTab("About", aboutPage);
        main.add(tabs, BorderLayout.CENTER);
        return main;
    }

    private void connect() {
        URI base = FazeApiClient.validateBaseUrl(
                BuildInfo.customApiUrlAllowed() ? baseUrlField.getText() : FazeApiClient.DEFAULT_BASE_URL);
        char[] key = apiKeyField.getPassword();
        char[] token = clientTokenField.getPassword();
        Credentials creds = Credentials.of(key, new String(token), artUuidField.getText());
        Arrays.fill(key, '\0');
        Arrays.fill(token, '\0');
        if (base == null) {
            loginMessage.setText("The API URL must use https.");
            return;
        }
        if (creds == null) {
            loginMessage.setText(SessionManager.ACCESS_DENIED_MESSAGE);
            return;
        }
        long wait = sessions.secondsUntilLoginAllowed();
        if (wait > 0) {
            loginMessage.setText("Too many attempts. Try again in " + wait + " s.");
            return;
        }
        if (BuildInfo.customApiUrlAllowed()) {
            settings.setBaseUrl(base.toString());
        }
        connectButton.setEnabled(false);
        loginMessage.setText("Connecting...");
        FazeApiClient client = clientFactory.apply(new LoginRequest(base, creds));
        try {
            background.submit(() -> {
                SessionManager.Status status = sessions.login(client);
                SwingUtilities.invokeLater(() -> {
                    connectButton.setEnabled(true);
                    if (status.state() == SessionManager.State.CONNECTED) {
                        clearCredentialFields();
                    }
                });
            });
        } catch (RejectedExecutionException e) {
            client.close();
            connectButton.setEnabled(true);
            loginMessage.setText("The extension is shutting down.");
        }
    }

    private void logout(String message) {
        setCapturing(false);
        onLogout.run();
        sessions.logout(message);
    }

    private void setCapturing(boolean on) {
        boolean allowed = on && sessions.canIngest();
        capturing.set(allowed);
        captureToggle.setSelected(allowed);
        captureToggle.setText(allowed ? "Stop capture" : "Start capture");
        captureToggle.putClientProperty(ROLE, allowed ? "stop" : "start");
        paint(captureToggle, theme.palette());
    }

    private void onStatus(SessionManager.Status status) {
        switch (status.state()) {
            case CONNECTED -> {
                SessionInfo s = status.session();
                statusChip.setText("Connected");
                statusChip.putClientProperty(ROLE, "chip-success");
                artLabel.setText(s.artName() + "  (" + s.role() + ", " + s.scope().assets().size() + " assets)");
                captureToggle.setEnabled(s.canIngest());
                captureToggle.setToolTipText(s.canIngest() ? null : "Editor role required to capture");
                if (!s.canIngest()) {
                    setCapturing(false);
                } else if (!connected) {
                    setCapturing(true);
                }
                if (!connected) {
                    updates.checkNow();
                }
                connected = true;
                fillAssets(s);
                cards.show(body, CARD_MAIN);
            }
            case CONNECTING -> {
                statusChip.setText("Connecting");
                statusChip.putClientProperty(ROLE, "chip-warning");
            }
            case DISCONNECTED -> {
                connected = false;
                setCapturing(false);
                statusChip.setText("Disconnected");
                statusChip.putClientProperty(ROLE, "chip-warning");
                loginMessage.setText(status.message().isEmpty() ? " " : status.message());
                assetsModel.setRowCount(0);
                excludeArea.setText("");
                shownScopeVersion = null;
                cards.show(body, CARD_LOGIN);
            }
        }
        applyPalette(theme.palette());
    }

    private void showUpdate(UpdateChecker.View view) {
        offered = view.offer();
        updateLabel.setText(view.message());
        boolean busy = view.state() == UpdateChecker.State.CHECKING || view.state() == UpdateChecker.State.DOWNLOADING;
        checkUpdateButton.setEnabled(!busy);
        showUpdateButton(view);
        if (view.state() == UpdateChecker.State.SAVED && view.saved() != null) {
            Dialogs.info(this, theme.palette(), "FAZE update", view.message() + "\n" + view.saved());
        }
    }

    /** Visible only while a newer version is known; a failed download keeps it so the user can retry. */
    void showUpdateButton(UpdateChecker.View view) {
        ReleaseOffer offer = view.offer();
        switch (view.state()) {
            case CHECKING, DOWNLOADING -> updateButton.setEnabled(false);
            case AVAILABLE, FAILED -> {
                updateButton.setVisible(offer != null || view.state() == UpdateChecker.State.AVAILABLE);
                updateButton.setEnabled(true);
                updateButton.setText(offer != null ? "Download version " + offer.version() : "New version available");
            }
            default -> updateButton.setVisible(false);
        }
    }

    private void confirmDownload() {
        ReleaseOffer offer = offered;
        if (offer == null) {
            Dialogs.info(this, theme.palette(), "FAZE update", updateLabel.getText() + "\n"
                    + "Build the new JAR from the " + BuildInfo.updateBranch() + " branch and load it in Extensions.");
            return;
        }
        boolean download = Dialogs.confirm(this, theme.palette(), "Download update",
                "Download FAZE " + offer.version() + "?\n"
                        + "The JAR is checked against the published SHA-256 and saved next to the current extension.\n"
                        + "This extension keeps running until you load the new JAR.", "Download");
        if (download) {
            updates.download();
        }
    }

    /** Refresh runs every minute; rebuilding an unchanged table would reset the user's selection and scroll. */
    private void fillAssets(SessionInfo s) {
        String version = s.scope().version();
        if (version.equals(shownScopeVersion)) {
            return;
        }
        shownScopeVersion = version;
        assetsModel.setRowCount(0);
        for (ScopeAsset a : s.scope().assets()) {
            assetsModel.addRow(new Object[]{a.assetId(), a.asset(), a.protocol(), a.type()});
        }
        excludeArea.setText(String.join("\n", s.scope().exclude()));
    }

    private void tick() {
        theme.checkBurpTheme();
        long v = log.version();
        if (v != shownVersion) {
            shownVersion = v;
            int scroll = trafficScroll.getVerticalScrollBar().getValue();
            trafficModel.setRows(log.snapshot());
            if (scroll > 0) {
                trafficScroll.getVerticalScrollBar().setValue(scroll);
            }
        }
        countersLabel.setText(String.format(
                "sent %d \u00b7 stored %d \u00b7 dup %d \u00b7 rejected %d \u00b7 dropped %d \u00b7 skipped %d \u00b7 waiting %d \u00b7 %d KiB",
                log.queued(), log.accepted(), log.duplicates(), log.rejected(), log.dropped(), log.skippedOutOfScope(),
                queue.size(), budget.used() / 1024));
    }

    /** Asset names, URLs and server messages are untrusted; Swing would otherwise render "&lt;html&gt;" text. */
    static <T extends JComponent> T plainText(T comp) {
        comp.putClientProperty("html.disable", Boolean.TRUE);
        if (comp instanceof JTable table) {
            DefaultTableCellRenderer renderer = new DefaultTableCellRenderer() {
                @Override
                public Component getTableCellRendererComponent(JTable t, Object value, boolean selected,
                                                               boolean focused, int row, int column) {
                    super.getTableCellRendererComponent(t, value, selected, focused, row, column);
                    setBorder(BorderFactory.createEmptyBorder(0, HeaderFilters.PAD, 0, HeaderFilters.PAD));
                    return this;
                }
            };
            renderer.putClientProperty("html.disable", Boolean.TRUE);
            table.setDefaultRenderer(Object.class, renderer);
            table.setDefaultRenderer(String.class, renderer);
        }
        return comp;
    }

    private static JLabel secondary(JLabel label) {
        label.putClientProperty(ROLE, "secondary");
        return label;
    }

    private void applyPalette(Palette p) {
        style(this, p);
        repaint();
    }

    static void style(Component comp, Palette p) {
        paint(comp, p);
        compact(comp);
    }

    /** Readable type: 13 pt body, bold only for headings and buttons. */
    private static void compact(Component comp) {
        Font font = comp.getFont();
        boolean button = comp instanceof javax.swing.AbstractButton && !(comp instanceof javax.swing.JCheckBox);
        if (font != null) {
            if (button) {
                if (!font.isBold() || font.getSize2D() != BODY) {
                    comp.setFont(font.deriveFont(Font.BOLD, BODY));
                }
            } else if (!font.isBold() && font.getSize2D() != BODY) {
                comp.setFont(font.deriveFont(BODY));
            }
        }
        if (comp instanceof JTable table) {
            compact(table.getTableHeader());
        }
        if (comp instanceof Container container) {
            for (Component child : container.getComponents()) {
                compact(child);
            }
        }
    }
    private static java.awt.Color withAlpha(java.awt.Color c, int alpha) {
        return new java.awt.Color(c.getRed(), c.getGreen(), c.getBlue(), alpha);
    }

    private static void paint(Component comp, Palette p) {
        Object role = comp instanceof JComponent jc ? jc.getClientProperty(ROLE) : null;
        if ("primary".equals(role)) {
            comp.setBackground(p.primaryFill());
            comp.setForeground(p.primaryLabel());
        } else if ("start".equals(role)) {
            comp.setBackground(new java.awt.Color(0x1F9D6B));
            comp.setForeground(java.awt.Color.WHITE);
        } else if ("stop".equals(role)) {
            comp.setBackground(new java.awt.Color(0xD64557));
            comp.setForeground(java.awt.Color.WHITE);
        } else if ("ghost".equals(role)) {
            comp.setBackground(p.selected());
            comp.setForeground(p.textPrimary());
        } else if ("transparent".equals(role)) {
            comp.setBackground(p.surface());
        } else if ("card".equals(role)) {
            comp.setBackground(p.surface());
            ((JComponent) comp).setBorder(new Flat.RoundBorder(withAlpha(p.border(), 90), p.canvas(), 18,
                    new Insets(36, 36, 36, 36)));
        } else if ("chip-success".equals(role)) {
            comp.setBackground(p.successTile());
            comp.setForeground(p.successText());
        } else if ("chip-warning".equals(role)) {
            comp.setBackground(p.warningTile());
            comp.setForeground(p.warningText());
        } else if ("error-text".equals(role)) {
            comp.setForeground(p.errorText());
        } else if ("secondary".equals(role)) {
            comp.setForeground(p.textSecondary());
        } else if (comp instanceof JTable table) {
            table.setBackground(p.surface());
            table.setForeground(p.textPrimary());
            table.setSelectionBackground(p.selected());
            table.setSelectionForeground(p.textPrimary());
            table.setGridColor(p.inset());
            table.getTableHeader().setBackground(p.inset());
            table.getTableHeader().setForeground(p.textSecondary());
            table.getTableHeader().putClientProperty(HeaderFilters.ACCENT, p.accentText());
            table.getTableHeader().putClientProperty(HeaderFilters.LINE, withAlpha(p.border(), 90));
            if (SwingUtilities.getAncestorOfClass(JScrollPane.class, table) instanceof JScrollPane scroll) {
                scroll.setBorder(BorderFactory.createLineBorder(withAlpha(p.border(), 90)));
            }
            // Swing attaches the header only once the table is displayed, so it is not reached as a child yet.
            paint(table.getTableHeader(), p);
        } else if (comp instanceof JTextField || comp instanceof JTextArea) {
            comp.setBackground(p.surface());
            comp.setForeground(p.textPrimary());
            ((javax.swing.text.JTextComponent) comp).setCaretColor(p.textPrimary());
            if (comp instanceof JTextField) {
                comp.setBackground(p.inset());
                if (Boolean.TRUE.equals(((JComponent) comp).getClientProperty(HeaderFilters.FILTER))) {
                    comp.setBackground(p.surface());
                    ((JComponent) comp).setBorder(BorderFactory.createCompoundBorder(
                            BorderFactory.createLineBorder(p.accentText()), BorderFactory.createEmptyBorder(1, 5, 1, 20)));
                } else {
                    ((JComponent) comp).setBorder(new Flat.RoundBorder(withAlpha(p.border(), 110),
                            p.surface(), 10, new Insets(12, 14, 12, 14),
                            (javax.swing.Icon) ((JComponent) comp).getClientProperty(ICON)));
                }
            }
        } else if (comp instanceof JPanel || comp instanceof JScrollPane || comp instanceof JTabbedPane
                || comp instanceof javax.swing.JViewport) {
            comp.setBackground(p.canvas());
            comp.setForeground(p.textPrimary());
            if (comp instanceof Flat.Tabs tabs) {
                tabs.putClientProperty(Flat.Tabs.SELECTED, p.selected());
                tabs.putClientProperty(HeaderFilters.ACCENT, p.accentText());
                tabs.putClientProperty(HeaderFilters.LINE, withAlpha(p.border(), 90));
            }
        } else if (comp instanceof JLabel) {
            comp.setForeground(p.textPrimary());
        } else if (comp instanceof javax.swing.JCheckBox box) {
            box.putClientProperty(HeaderFilters.ACCENT, p.accentText());
            comp.setBackground(p.canvas());
            comp.setForeground(p.textPrimary());
        }
        if (comp instanceof Container container) {
            for (Component child : container.getComponents()) {
                paint(child, p);
            }
        }
    }
}
