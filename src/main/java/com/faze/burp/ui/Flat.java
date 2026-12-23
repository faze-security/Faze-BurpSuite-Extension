package com.faze.burp.ui;

import javax.swing.AbstractButton;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JToggleButton;
import javax.swing.border.AbstractBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.plaf.basic.BasicButtonUI;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.geom.Area;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Line2D;
import java.awt.geom.Path2D;
import java.awt.geom.RoundRectangle2D;

/** Small flat, rounded widgets so the tab looks like the FAZE web app instead of stock Swing. */
final class Flat {

    private Flat() {
    }

    private static void quality(Graphics2D g) {
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
    }

    private static Color mix(Color a, Color b, double t) {
        return new Color(
                (int) Math.round(a.getRed() + (b.getRed() - a.getRed()) * t),
                (int) Math.round(a.getGreen() + (b.getGreen() - a.getGreen()) * t),
                (int) Math.round(a.getBlue() + (b.getBlue() - a.getBlue()) * t));
    }

    private static void style(AbstractButton b) {
        b.setUI(new ButtonUi());
        b.setOpaque(false);
        b.setContentAreaFilled(false);
        b.setBorderPainted(false);
        b.setFocusPainted(false);
        b.setRolloverEnabled(true);
        b.setMargin(new Insets(0, 0, 0, 0));
        b.setBorder(new EmptyBorder(8, 18, 8, 18));
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
    }

    static final class Button extends JButton {
        Button(String text) {
            super(text);
            style(this);
        }

        @Override
        public void updateUI() {
            super.updateUI();
            if (getBorder() != null) {
                style(this);
            }
        }
    }

    static final class Toggle extends JToggleButton {
        Toggle(String text) {
            super(text);
            style(this);
        }

        @Override
        public void updateUI() {
            super.updateUI();
            if (getBorder() != null) {
                style(this);
            }
        }
    }

    private static final class ButtonUi extends BasicButtonUI {
        @Override
        public void paint(Graphics g, JComponent c) {
            AbstractButton b = (AbstractButton) c;
            Graphics2D g2 = (Graphics2D) g.create();
            quality(g2);
            Color bg = b.getBackground();
            if (!b.isEnabled()) {
                bg = mix(bg, c.getParent() == null ? bg : c.getParent().getBackground(), 0.6);
            } else if (b.getModel().isPressed()) {
                bg = mix(bg, Color.BLACK, 0.18);
            } else if (b.getModel().isRollover()) {
                bg = mix(bg, Color.WHITE, 0.14);
            }
            g2.setColor(bg);
            g2.fillRoundRect(0, 0, c.getWidth(), c.getHeight(), 10, 10);
            g2.dispose();
            super.paint(g, c);
        }

        @Override
        protected void paintText(Graphics g, AbstractButton b, Rectangle textRect, String text) {
            Graphics2D g2 = (Graphics2D) g.create();
            quality(g2);
            Color fg = b.getForeground();
            g2.setColor(b.isEnabled() ? fg : mix(fg, b.getBackground(), 0.5));
            g2.setFont(b.getFont());
            FontMetrics fm = g2.getFontMetrics();
            g2.drawString(text, textRect.x, textRect.y + fm.getAscent());
            g2.dispose();
        }
    }

    /** A status label with a rounded background. */
    static final class Pill extends JLabel {
        Pill(String text) {
            super(text);
            setOpaque(false);
            setBorder(new EmptyBorder(3, 12, 3, 12));
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            quality(g2);
            g2.setColor(getBackground());
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), getHeight(), getHeight());
            g2.dispose();
            super.paintComponent(g);
        }
    }

    /**
     * Rounded outline with padding. The corners outside the curve are filled with {@code outside}, so a
     * rectangular text field or card looks rounded without a custom component.
     */
    static final class RoundBorder extends AbstractBorder {
        private final Color line;
        private final Color outside;
        private final int radius;
        private final Insets pad;
        private final Icon icon;

        RoundBorder(Color line, Color outside, int radius, Insets pad) {
            this(line, outside, radius, pad, null);
        }

        RoundBorder(Color line, Color outside, int radius, Insets pad, Icon icon) {
            this.line = line;
            this.outside = outside;
            this.radius = radius;
            this.pad = icon == null ? pad : new Insets(pad.top, pad.left + icon.getIconWidth() + 10, pad.bottom, pad.right);
            this.icon = icon;
        }

        @Override
        public void paintBorder(Component c, Graphics g, int x, int y, int w, int h) {
            Graphics2D g2 = (Graphics2D) g.create();
            quality(g2);
            Area corners = new Area(new Rectangle(x, y, w, h));
            corners.subtract(new Area(new RoundRectangle2D.Float(x, y, w - 1, h - 1, radius, radius)));
            g2.setColor(outside);
            g2.fill(corners);
            g2.setColor(line);
            g2.draw(new RoundRectangle2D.Float(x + 0.5f, y + 0.5f, w - 2, h - 2, radius, radius));
            g2.dispose();
            if (icon != null) {
                icon.paintIcon(c, g, x + pad.left - icon.getIconWidth() - 10, y + (h - icon.getIconHeight()) / 2);
            }
        }

        @Override
        public Insets getBorderInsets(Component c) {
            return new Insets(pad.top, pad.left, pad.bottom, pad.right);
        }
    }

    enum Kind { GLOBE, KEY, TOKEN, ART, EYE, EYE_OFF, SUN, MOON, MONITOR, SEARCH }

    /** Line icons drawn with Java2D in the component's own text colour; no image files to ship. */
    record Glyph(Kind kind, int size) implements Icon {
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            quality(g2);
            g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            Color fg = c.getForeground();
            g2.setColor(new Color(fg.getRed(), fg.getGreen(), fg.getBlue(), 190));
            g2.setStroke(new java.awt.BasicStroke(1.6f, java.awt.BasicStroke.CAP_ROUND, java.awt.BasicStroke.JOIN_ROUND));
            g2.translate(x, y);
            double s = size;
            switch (kind) {
                case GLOBE -> {
                    g2.draw(new Ellipse2D.Double(1.5, 1.5, s - 3, s - 3));
                    g2.draw(new Ellipse2D.Double(s * 0.32, 1.5, s * 0.36, s - 3));
                    g2.draw(new Line2D.Double(1.5, s / 2, s - 1.5, s / 2));
                }
                case KEY -> {
                    g2.draw(new Ellipse2D.Double(1.5, s * 0.3, s * 0.4, s * 0.4));
                    g2.draw(new Line2D.Double(s * 0.45, s / 2, s - 2, s / 2));
                    g2.draw(new Line2D.Double(s * 0.75, s / 2, s * 0.75, s * 0.72));
                    g2.draw(new Line2D.Double(s - 2, s / 2, s - 2, s * 0.68));
                }
                case TOKEN -> {
                    Path2D shield = new Path2D.Double();
                    shield.moveTo(s / 2, 1.5);
                    shield.lineTo(s - 2, s * 0.22);
                    shield.lineTo(s - 2, s * 0.55);
                    shield.quadTo(s - 3, s * 0.85, s / 2, s - 1.5);
                    shield.quadTo(3, s * 0.85, 2, s * 0.55);
                    shield.lineTo(2, s * 0.22);
                    shield.closePath();
                    g2.draw(shield);
                }
                case ART -> {
                    Path2D hex = new Path2D.Double();
                    hex.moveTo(s / 2, 1.5);
                    hex.lineTo(s - 2, s * 0.27);
                    hex.lineTo(s - 2, s * 0.73);
                    hex.lineTo(s / 2, s - 1.5);
                    hex.lineTo(2, s * 0.73);
                    hex.lineTo(2, s * 0.27);
                    hex.closePath();
                    g2.draw(hex);
                    g2.draw(new Line2D.Double(s / 2, s / 2, s / 2, s - 1.5));
                    g2.draw(new Line2D.Double(s / 2, s / 2, 2, s * 0.27));
                    g2.draw(new Line2D.Double(s / 2, s / 2, s - 2, s * 0.27));
                }
                case SUN -> {
                    g2.draw(new Ellipse2D.Double(s * 0.3, s * 0.3, s * 0.4, s * 0.4));
                    for (int i = 0; i < 8; i++) {
                        double a = i * Math.PI / 4;
                        g2.draw(new Line2D.Double(s / 2 + Math.cos(a) * s * 0.34, s / 2 + Math.sin(a) * s * 0.34,
                                s / 2 + Math.cos(a) * s * 0.48, s / 2 + Math.sin(a) * s * 0.48));
                    }
                }
                case MOON -> {
                    Path2D moon = new Path2D.Double();
                    moon.moveTo(s * 0.62, 2);
                    moon.curveTo(s * 0.2, 2, 1.5, s * 0.3, 1.5, s * 0.55);
                    moon.curveTo(1.5, s * 0.8, s * 0.3, s - 2, s * 0.55, s - 2);
                    moon.curveTo(s * 0.8, s - 2, s - 2, s * 0.8, s - 2, s * 0.62);
                    moon.curveTo(s * 0.45, s * 0.7, s * 0.4, s * 0.3, s * 0.62, 2);
                    g2.draw(moon);
                }
                case MONITOR -> {
                    g2.draw(new java.awt.geom.RoundRectangle2D.Double(1.5, 2, s - 3, s * 0.62, 3, 3));
                    g2.draw(new Line2D.Double(s / 2, s * 0.64 + 2, s / 2, s - 3));
                    g2.draw(new Line2D.Double(s * 0.3, s - 2.5, s * 0.7, s - 2.5));
                }
                case SEARCH -> {
                    g2.draw(new Ellipse2D.Double(1.5, 1.5, s * 0.58, s * 0.58));
                    g2.draw(new Line2D.Double(s * 0.62, s * 0.62, s - 1.5, s - 1.5));
                }
                case EYE, EYE_OFF -> {
                    Path2D eye = new Path2D.Double();
                    eye.moveTo(1, s / 2);
                    eye.quadTo(s / 2, -s * 0.12, s - 1, s / 2);
                    eye.quadTo(s / 2, s * 1.12, 1, s / 2);
                    g2.draw(eye);
                    g2.draw(new Ellipse2D.Double(s / 2 - 2.6, s / 2 - 2.6, 5.2, 5.2));
                    if (kind == Kind.EYE_OFF) {
                        g2.draw(new Line2D.Double(2.5, s - 2.5, s - 2.5, 2.5));
                    }
                }
            }
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return size;
        }

        @Override
        public int getIconHeight() {
            return size;
        }
    }
}