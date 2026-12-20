package com.faze.burp.ui;

import com.faze.burp.sync.TrafficLog;

import javax.swing.table.AbstractTableModel;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;

final class TrafficTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {"Time", "Tool", "Method", "URL", "Status", "Result", "Detail"};
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private List<TrafficLog.Entry> rows = List.of();

    void setRows(List<TrafficLog.Entry> next) {
        rows = next;
        fireTableDataChanged();
    }

    @Override
    public int getRowCount() {
        return rows.size();
    }

    @Override
    public int getColumnCount() {
        return COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
        return COLUMNS[column];
    }

    @Override
    public Object getValueAt(int row, int column) {
        TrafficLog.Entry e = rows.get(row);
        return switch (column) {
            case 0 -> new TimeCell(e.time(), TIME.format(e.time()));
            case 1 -> e.source();
            case 2 -> e.method();
            case 3 -> e.url();
            case 4 -> e.status() == 0 ? "" : String.valueOf(e.status());
            case 5 -> e.outcome().name().toLowerCase();
            default -> e.detail();
        };
    }

    /** Display text is HH:mm:ss; sorting uses the full timestamp so midnight does not reverse the order. */
    record TimeCell(Instant time, String text) implements Comparable<TimeCell> {
        @Override
        public int compareTo(TimeCell other) {
            return time.compareTo(other.time);
        }

        @Override
        public String toString() {
            return text;
        }
    }
}
