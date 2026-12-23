package com.faze.burp.ui;

import com.faze.burp.ui.theme.Palette;
import org.junit.jupiter.api.Test;

import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Tabs and popups take their colours from FAZE's palette, whatever theme Burp uses. */
class PaletteTest {

    private static BufferedImage draw(Component comp, Dimension size) {
        comp.setSize(size);
        layout(comp);
        BufferedImage image = new BufferedImage(size.width, size.height, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = image.createGraphics();
        comp.paint(g);
        g.dispose();
        return image;
    }

    private static void layout(Component comp) {
        comp.doLayout();
        if (comp instanceof Container c) {
            for (Component child : c.getComponents()) {
                layout(child);
            }
        }
    }

    @Test
    void selectedTabUsesThePalette() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            for (Palette p : new Palette[]{Palette.LIGHT, Palette.DARK, Palette.LIGHT}) {
                Flat.Tabs tabs = new Flat.Tabs();
                tabs.addTab("Traffic", new JPanel());
                tabs.addTab("About", new JLabel("x"));
                FazePanel.style(tabs, p);
                BufferedImage image = draw(tabs, new Dimension(400, 200));
                java.awt.Rectangle first = tabs.getBoundsAt(0);
                java.awt.Rectangle second = tabs.getBoundsAt(1);
                assertEquals(p.selected(), new Color(image.getRGB(first.x + 2, first.y + 2)));
                assertEquals(p.accentText(), new Color(image.getRGB(first.x + 2, first.y + first.height - 2)));
                assertEquals(p.canvas(), new Color(image.getRGB(second.x + 2, second.y + 2)));
            }
        });
    }

    @Test
    void popupUsesThePaletteAndFitsItsText() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            for (Palette p : new Palette[]{Palette.LIGHT, Palette.DARK}) {
                JPanel shortText = Dialogs.content(p, "One line.", Dialogs.button("OK", "primary"), null);
                JPanel longText = Dialogs.content(p, "word ".repeat(120), Dialogs.button("OK", "primary"),
                        Dialogs.button("Cancel", "ghost"));
                assertTrue(longText.getPreferredSize().height > shortText.getPreferredSize().height + 50);
                BufferedImage image = draw(longText, longText.getPreferredSize());
                assertEquals(p.surface(), new Color(image.getRGB(3, 3)));
                assertEquals(p.surface(), new Color(image.getRGB(24, image.getHeight() - 6)));
            }
        });
    }
}
