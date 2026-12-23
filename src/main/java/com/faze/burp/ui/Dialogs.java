package com.faze.burp.ui;

import com.faze.burp.ui.theme.Palette;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JPanel;
import javax.swing.JRootPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dialog;
import java.awt.FlowLayout;
import java.awt.event.KeyEvent;

/** Message boxes in the FAZE palette. {@code JOptionPane} would follow Burp's theme instead. */
final class Dialogs {

    private static final int TEXT_WIDTH = 460;

    private Dialogs() {
    }

    static void info(Component parent, Palette palette, String title, String message) {
        show(parent, palette, title, message, "OK", null);
    }

    /** True only when the user pressed {@code ok}; closing the window or Esc means no. */
    static boolean confirm(Component parent, Palette palette, String title, String message, String ok) {
        return show(parent, palette, title, message, ok, "Cancel");
    }

    private static boolean show(Component parent, Palette palette, String title, String message,
                                String ok, String cancel) {
        JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(parent), title,
                Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
        boolean[] accepted = new boolean[1];
        JButton yes = button(ok, "primary");
        yes.addActionListener(e -> {
            accepted[0] = true;
            dialog.dispose();
        });
        JButton no = cancel == null ? null : button(cancel, "ghost");
        if (no != null) {
            no.addActionListener(e -> dialog.dispose());
        }
        dialog.setContentPane(content(palette, message, yes, no));
        JRootPane root = dialog.getRootPane();
        root.setBackground(palette.surface());
        // Read by FlatLaf, Burp's look and feel, for the title bar; ignored by any other.
        root.putClientProperty("JRootPane.titleBarBackground", palette.surface());
        root.putClientProperty("JRootPane.titleBarForeground", palette.textPrimary());
        root.setDefaultButton(yes);
        root.registerKeyboardAction(e -> dialog.dispose(), KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                JComponent.WHEN_IN_FOCUSED_WINDOW);
        dialog.pack();
        dialog.setResizable(false);
        dialog.setLocationRelativeTo(parent);
        yes.requestFocusInWindow();
        dialog.setVisible(true);
        return accepted[0];
    }

    static JPanel content(Palette palette, String message, JButton ok, JButton cancel) {
        JTextArea text = FazePanel.plainText(new JTextArea(message));
        text.setEditable(false);
        text.setLineWrap(true);
        text.setWrapStyleWord(true);
        text.setBorder(null);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttons.putClientProperty(FazePanel.ROLE, "transparent");
        if (cancel != null) {
            buttons.add(cancel);
        }
        buttons.add(ok);

        JPanel panel = new JPanel(new BorderLayout(0, 20));
        panel.putClientProperty(FazePanel.ROLE, "transparent");
        panel.setBorder(BorderFactory.createEmptyBorder(20, 22, 18, 18));
        panel.add(text, BorderLayout.CENTER);
        panel.add(buttons, BorderLayout.SOUTH);
        FazePanel.style(panel, palette);
        // A wrapped text area knows its height only once it has a width.
        text.setSize(TEXT_WIDTH, Short.MAX_VALUE);
        return panel;
    }

    static JButton button(String label, String role) {
        JButton b = new Flat.Button(label);
        b.putClientProperty(FazePanel.ROLE, role);
        return b;
    }
}
