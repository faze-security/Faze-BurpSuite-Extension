package com.faze.burp.ui;

import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.JTableHeader;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableColumnModel;
import javax.swing.table.TableModel;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.Locale;

/**
 * Adds sort, column move and a search icon in each header. Clicking the icon opens a text box in place of
 * that header; an active filter stays visible in the header after the box closes. Filter text stays with
 * its column when the user drags that column to a new place.
 */
final class HeaderFilters {

    /** Marks a column filter so the panel paints it with a short border instead of the login-field padding. */
    static final String FILTER = "faze.filter";
    /** Header client property: the colour of a column that is being filtered. */
    static final String ACCENT = "faze.accent";
    /** Header client property: the colour of the lines between header cells. */
    static final String LINE = "faze.line";
    /** Space left and right of the text, the same in header and rows so they line up. */
    static final int PAD = 8;

    private static final int HEIGHT = 30;
    private static final int MIN_FIELD_WIDTH = 150;
    private static final Icon SEARCH = new Flat.Glyph(Flat.Kind.SEARCH, 13);

    private HeaderFilters() {
    }

    /**
     * Call before the table is put on screen. Returns {@code scroll} with a bar under it that shows how many
     * rows match and clears every filter; the bar is hidden while nothing is filtered.
     */
    static JComponent install(JTable table, JScrollPane scroll) {
        TableRowSorter<TableModel> sorter = new TableRowSorter<>(table.getModel());
        table.setRowSorter(sorter);
        for (int column = 0; column < table.getColumnCount(); column++) {
            if ("Status".equals(table.getColumnName(column))) {
                sorter.setComparator(column, HeaderFilters::compareStatus);
            }
        }

        FilterField[] fields = new FilterField[table.getColumnCount()];
        Header header = new Header(table.getColumnModel(), fields);
        for (int i = 0; i < fields.length; i++) {
            FilterField field = new FilterField(header);
            field.putClientProperty(FILTER, Boolean.TRUE);
            field.setToolTipText("Show only rows whose " + table.getColumnName(i)
                    + " contains this text. Enter closes, Esc clears, Tab goes to the next column.");
            field.setVisible(false);
            field.getDocument().addDocumentListener(new DocumentListener() {
                @Override
                public void insertUpdate(DocumentEvent e) {
                    apply(sorter, fields);
                }

                @Override
                public void removeUpdate(DocumentEvent e) {
                    apply(sorter, fields);
                }

                @Override
                public void changedUpdate(DocumentEvent e) {
                    apply(sorter, fields);
                }
            });
            fields[i] = field;
            header.add(field);
        }
        header.setReorderingAllowed(true);
        header.setPreferredSize(new Dimension(0, HEIGHT));
        header.setDefaultRenderer(new Renderer(header.getDefaultRenderer(), fields));
        table.setTableHeader(header);

        JLabel count = new JLabel();
        JButton clear = new Flat.Button("Clear filters");
        clear.putClientProperty(FazePanel.ROLE, "ghost");
        clear.setBorder(new EmptyBorder(4, 12, 4, 12));
        clear.addActionListener(e -> {
            for (FilterField field : fields) {
                field.setText("");
            }
            header.closeAll();
        });
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, PAD, 6));
        bar.add(count);
        bar.add(clear);
        bar.setVisible(false);
        sorter.addRowSorterListener(e -> {
            count.setText(sorter.getViewRowCount() + " of " + sorter.getModelRowCount() + " rows match");
            bar.setVisible(sorter.getRowFilter() != null);
        });
        JPanel page = new JPanel(new BorderLayout());
        page.add(scroll, BorderLayout.CENTER);
        page.add(bar, BorderLayout.SOUTH);
        return page;
    }

    /** The table header itself, so the filter boxes survive Swing reinstalling it on every display. */
    static final class Header extends JTableHeader {
        private final FilterField[] fields;

        Header(TableColumnModel columns, FilterField[] fields) {
            super(columns);
            this.fields = fields;
        }

        /** View column whose search icon is at {@code p}, or -1. */
        private int iconAt(Point p) {
            int view = columnAtPoint(p);
            if (view < 0) {
                return -1;
            }
            Rectangle cell = getHeaderRect(view);
            int fromRight = cell.x + cell.width - p.x;
            return fromRight >= PAD - 3 && fromRight <= PAD + SEARCH.getIconWidth() + 3 ? view : -1;
        }

        /** Tab and Shift+Tab: search in the neighbouring column too, keeping the text typed so far. */
        void openNext(FilterField from, int step) {
            int columns = getColumnModel().getColumnCount();
            for (int view = 0; view < columns; view++) {
                if (fields[getTable().convertColumnIndexToModel(view)] == from) {
                    open((view + step + columns) % columns);
                    return;
                }
            }
        }

        void open(int view) {
            closeAll();
            FilterField field = fields[getTable().convertColumnIndexToModel(view)];
            field.setVisible(true);
            doLayout();
            field.selectAll();
            field.requestFocusInWindow();
            repaint();
        }

        void closeAll() {
            for (FilterField field : fields) {
                field.setVisible(false);
            }
            repaint();
        }

        @Override
        public void doLayout() {
            for (int view = 0; view < getColumnModel().getColumnCount(); view++) {
                FilterField field = fields[getTable().convertColumnIndexToModel(view)];
                if (field.isVisible()) {
                    Rectangle cell = getHeaderRect(view);
                    int width = Math.max(cell.width, MIN_FIELD_WIDTH);
                    int x = Math.max(0, Math.min(cell.x, getWidth() - width));
                    field.setBounds(x, 1, width, Math.max(0, cell.height - 2));
                }
            }
        }

        /** The icon opens the box; it must not also sort the column or start a column drag. */
        @Override
        protected void processMouseEvent(MouseEvent e) {
            boolean click = e.getID() == MouseEvent.MOUSE_PRESSED || e.getID() == MouseEvent.MOUSE_RELEASED
                    || e.getID() == MouseEvent.MOUSE_CLICKED;
            int view = click && SwingUtilities.isLeftMouseButton(e) ? iconAt(e.getPoint()) : -1;
            if (e.getID() == MouseEvent.MOUSE_PRESSED) {
                if (view >= 0) {
                    open(view);
                } else {
                    closeAll();
                }
            }
            if (view < 0 || e.getID() == MouseEvent.MOUSE_RELEASED) {
                super.processMouseEvent(e);
            }
        }

        @Override
        public String getToolTipText(MouseEvent e) {
            int view = columnAtPoint(e.getPoint());
            if (view < 0) {
                return null;
            }
            String name = getTable().getColumnName(view);
            String text = fields[getTable().convertColumnIndexToModel(view)].getText().strip();
            if (!text.isEmpty()) {
                return name + " contains: " + text;
            }
            return iconAt(e.getPoint()) >= 0 ? "Search in " + name : "Click to sort. Drag to move the column.";
        }

        @Override
        public void updateUI() {
            super.updateUI();
            if (getDefaultRenderer() instanceof Renderer r && r.base instanceof Component c) {
                SwingUtilities.updateComponentTreeUI(c);
            }
        }
    }

    /** The look and feel's own header cell, plus the icon and the active filter text. */
    private static final class Renderer implements TableCellRenderer {
        private final TableCellRenderer base;
        private final FilterField[] fields;

        Renderer(TableCellRenderer base, FilterField[] fields) {
            this.base = base;
            this.fields = fields;
        }

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected, boolean focused,
                                                       int row, int column) {
            String text = fields[table.convertColumnIndexToModel(column)].getText().strip();
            Component cell = base.getTableCellRendererComponent(table,
                    text.isEmpty() ? value : value + ": " + text, selected, focused, row, column);
            JTableHeader header = table.getTableHeader();
            boolean accented = !text.isEmpty() && header.getClientProperty(ACCENT) instanceof Color;
            cell.setForeground(accented ? (Color) header.getClientProperty(ACCENT) : header.getForeground());
            if (cell instanceof JLabel label) {
                label.putClientProperty("html.disable", Boolean.TRUE);
                label.setHorizontalAlignment(JLabel.LEADING);
                label.setBorder(new IconBorder(header.getClientProperty(LINE) instanceof Color line
                        ? line : header.getForeground()));
            }
            return cell;
        }
    }

    /** Reserves room for the icon, so it never covers the column name and moves with a dragged column. */
    private static final class IconBorder extends EmptyBorder {
        private final Color line;

        IconBorder(Color line) {
            super(0, PAD, 1, PAD + SEARCH.getIconWidth() + 4);
            this.line = line;
        }

        @Override
        public void paintBorder(Component c, Graphics g, int x, int y, int width, int height) {
            g.setColor(line);
            g.fillRect(x, y + height - 1, width, 1);
            g.fillRect(x + width - 1, y + 6, 1, height - 13);
            SEARCH.paintIcon(c, g, x + width - PAD - SEARCH.getIconWidth(), y + (height - SEARCH.getIconHeight()) / 2);
        }    }

    /** Text box with a clear button at its right end. Closing it keeps the filter; clearing removes it. */
    private static final class FilterField extends JTextField {
        private static final int CLEAR_WIDTH = 20;

        FilterField(Header header) {
            addActionListener(e -> close(header));
            registerKeyboardAction(e -> {
                setText("");
                close(header);
            }, KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), WHEN_FOCUSED);
            setFocusTraversalKeysEnabled(false);
            registerKeyboardAction(e -> header.openNext(this, 1),
                    KeyStroke.getKeyStroke(KeyEvent.VK_TAB, 0), WHEN_FOCUSED);
            registerKeyboardAction(e -> header.openNext(this, -1),
                    KeyStroke.getKeyStroke(KeyEvent.VK_TAB, InputEvent.SHIFT_DOWN_MASK), WHEN_FOCUSED);
            addFocusListener(new FocusAdapter() {
                @Override
                public void focusLost(FocusEvent e) {
                    if (!e.isTemporary()) {
                        setVisible(false);
                        header.repaint();
                    }
                }
            });
            MouseAdapter mouse = new MouseAdapter() {
                @Override
                public void mousePressed(MouseEvent e) {
                    if (e.getX() >= getWidth() - CLEAR_WIDTH) {
                        setText("");
                        close(header);
                    }
                }

                @Override
                public void mouseMoved(MouseEvent e) {
                    setCursor(Cursor.getPredefinedCursor(e.getX() >= getWidth() - CLEAR_WIDTH
                            ? Cursor.HAND_CURSOR : Cursor.TEXT_CURSOR));
                }
            };
            addMouseListener(mouse);
            addMouseMotionListener(mouse);
        }

        private void close(Header header) {
            header.closeAll();
            header.getTable().requestFocusInWindow();
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(getForeground());
            int x = getWidth() - CLEAR_WIDTH / 2 - 2;
            int y = getHeight() / 2;
            g2.drawLine(x - 3, y - 3, x + 3, y + 3);
            g2.drawLine(x - 3, y + 3, x + 3, y - 3);
            g2.dispose();
        }
    }

    private static void apply(TableRowSorter<TableModel> sorter, JTextField[] fields) {
        String[] needles = new String[fields.length];
        boolean any = false;
        for (int i = 0; i < fields.length; i++) {
            needles[i] = fields[i].getText().strip().toLowerCase(Locale.ROOT);
            any |= !needles[i].isEmpty();
        }
        if (!any) {
            sorter.setRowFilter(null);
            return;
        }
        sorter.setRowFilter(new RowFilter<TableModel, Integer>() {
            @Override
            public boolean include(Entry<? extends TableModel, ? extends Integer> entry) {
                for (int column = 0; column < needles.length; column++) {
                    if (needles[column].isEmpty()) {
                        continue;
                    }
                    Object value = entry.getValue(column);
                    String text = value == null ? "" : value.toString().toLowerCase(Locale.ROOT);
                    if (!text.contains(needles[column])) {
                        return false;
                    }
                }
                return true;
            }
        });
    }

    /** Status cells are text so an empty status stays blank; numeric order still applies. */
    private static int compareStatus(Object left, Object right) {
        return Integer.compare(statusNumber(left), statusNumber(right));
    }

    private static int statusNumber(Object value) {
        if (value == null) {
            return -1;
        }
        try {
            String text = value.toString();
            return text.isEmpty() ? -1 : Integer.parseInt(text);
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
