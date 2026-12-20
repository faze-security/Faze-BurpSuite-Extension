package com.faze.burp.ui;

import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.RowFilter;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.event.ListSelectionEvent;
import javax.swing.event.TableColumnModelEvent;
import javax.swing.event.TableColumnModelListener;
import javax.swing.table.TableColumn;
import javax.swing.table.TableModel;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.util.Locale;

/**
 * Adds sort, column move and a filter box under each header. Filter text stays with its column
 * when the user drags that column to a new place.
 */
final class HeaderFilters {

    /** Marks a column filter so the panel paints it with a short border instead of the login-field padding. */
    static final String FILTER = "faze.filter";

    private HeaderFilters() {
    }

    static void install(JTable table, JScrollPane scroll) {
        table.getTableHeader().setReorderingAllowed(true);
        table.getTableHeader().setToolTipText("Click to sort. Drag to move the column.");

        TableRowSorter<TableModel> sorter = new TableRowSorter<>(table.getModel());
        table.setRowSorter(sorter);
        for (int column = 0; column < table.getColumnCount(); column++) {
            if ("Status".equals(table.getColumnName(column))) {
                sorter.setComparator(column, HeaderFilters::compareStatus);
            }
        }

        int columns = table.getColumnCount();
        JTextField[] fields = new JTextField[columns];
        JPanel filters = new JPanel(null);
        filters.setPreferredSize(new Dimension(0, 28));
        for (int i = 0; i < columns; i++) {
            JTextField field = new JTextField();
            field.putClientProperty(FILTER, Boolean.TRUE);
            field.putClientProperty("JTextField.placeholderText", "Filter");
            field.setToolTipText("Filter " + table.getColumnName(i));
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
            filters.add(field);
        }

        Runnable place = () -> place(table, filters, fields);
        table.getColumnModel().addColumnModelListener(new TableColumnModelListener() {
            @Override
            public void columnAdded(TableColumnModelEvent e) {
                place.run();
            }

            @Override
            public void columnRemoved(TableColumnModelEvent e) {
                place.run();
            }

            @Override
            public void columnMoved(TableColumnModelEvent e) {
                place.run();
            }

            @Override
            public void columnMarginChanged(javax.swing.event.ChangeEvent e) {
                place.run();
            }

            @Override
            public void columnSelectionChanged(ListSelectionEvent e) {
            }
        });
        table.getTableHeader().addComponentListener(new ComponentAdapter() {
            @Override
            public void componentResized(ComponentEvent e) {
                place.run();
            }
        });

        JPanel header = new JPanel(new BorderLayout());
        header.add(table.getTableHeader(), BorderLayout.NORTH);
        header.add(filters, BorderLayout.SOUTH);
        scroll.setColumnHeaderView(header);
        place.run();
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

    private static void place(JTable table, JPanel filters, JTextField[] fields) {
        int height = 28;
        int x = 0;
        for (int view = 0; view < table.getColumnCount(); view++) {
            TableColumn column = table.getColumnModel().getColumn(view);
            int columnWidth = column.getWidth();
            fields[column.getModelIndex()].setBounds(x, 1, Math.max(0, columnWidth - 2), height - 2);
            x += columnWidth;
        }
        filters.setPreferredSize(new Dimension(x, height));
        filters.revalidate();
        filters.repaint();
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
