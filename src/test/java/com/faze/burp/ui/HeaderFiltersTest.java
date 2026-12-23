package com.faze.burp.ui;

import com.faze.burp.sync.TrafficLog;
import org.junit.jupiter.api.Test;

import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import javax.swing.table.JTableHeader;
import java.awt.Component;
import java.awt.Container;
import java.awt.Rectangle;
import java.awt.event.ActionEvent;
import java.awt.event.MouseEvent;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HeaderFiltersTest {

    private static final int METHOD = 2;
    private static final int URL = 3;

    private static final List<TrafficLog.Entry> ROWS = List.of(
            entry("GET", "https://a.example.com/api/users"),
            entry("POST", "https://a.example.com/API/login"),
            entry("GET", "https://a.example.com/vendor/wow.min.js"));

    private static TrafficLog.Entry entry(String method, String url) {
        return new TrafficLog.Entry(Instant.EPOCH, "PROXY", method, url, 200, TrafficLog.Outcome.ACCEPTED, "");
    }

    /** A displayed traffic table; adding the scroll pane is what makes Swing reinstall the header. */
    private static JTable shown(TrafficTableModel model) {
        JTable table = new JTable(model);
        JScrollPane scroll = new JScrollPane(table);
        HeaderFilters.install(table, scroll).addNotify();
        assertSame(table.getTableHeader(), scroll.getColumnHeader().getView());
        table.getTableHeader().setSize(table.getColumnModel().getTotalColumnWidth(), 28);
        model.setRows(ROWS);
        return table;
    }

    private static void click(JTable table, int view, int offset) {
        JTableHeader header = table.getTableHeader();
        Rectangle cell = header.getHeaderRect(view);
        for (int id : new int[]{MouseEvent.MOUSE_PRESSED, MouseEvent.MOUSE_RELEASED, MouseEvent.MOUSE_CLICKED}) {
            int x = cell.x + offset;
            header.dispatchEvent(new MouseEvent(header, id, 0, 0, x, 14, x, 14, 1, false, MouseEvent.BUTTON1));
        }
    }

    private static void clickIcon(JTable table, int view) {
        click(table, view, table.getTableHeader().getHeaderRect(view).width - 14);
    }

    /** The box that is open now, or null. */
    private static JTextField open(JTable table) {
        JTextField found = null;
        for (Component c : table.getTableHeader().getComponents()) {
            if (c instanceof JTextField f && f.isVisible()) {
                assertNull(found, "only one box may be open");
                found = f;
            }
        }
        return found;
    }

    private static void onEdt(Runnable test) throws Exception {
        SwingUtilities.invokeAndWait(test);
    }

    @Test
    void boxesAreClosedUntilTheIconIsClickedAndTheIconDoesNotSort() throws Exception {
        onEdt(() -> {
            JTable table = shown(new TrafficTableModel());
            assertNull(open(table));

            clickIcon(table, URL);
            assertEquals(table.getTableHeader().getHeaderRect(URL).x, open(table).getX());
            assertTrue(table.getRowSorter().getSortKeys().isEmpty());

            click(table, METHOD, 20);
            assertNull(open(table));
            assertFalse(table.getRowSorter().getSortKeys().isEmpty());
        });
    }

    @Test
    void urlFilterIsACaseInsensitiveSubstringAndStaysAfterTheBoxCloses() throws Exception {
        onEdt(() -> {
            TrafficTableModel model = new TrafficTableModel();
            JTable table = shown(model);
            clickIcon(table, URL);
            JTextField url = open(table);
            url.setText("api/");
            assertEquals(2, table.getRowCount());

            url.postActionEvent();
            assertNull(open(table));
            model.setRows(ROWS);
            assertEquals(2, table.getRowCount());

            clickIcon(table, METHOD);
            open(table).setText("post");
            assertEquals(1, table.getRowCount());
        });
    }

    @Test
    void escapeClearsTheFilterAndCloses() throws Exception {
        onEdt(() -> {
            JTable table = shown(new TrafficTableModel());
            clickIcon(table, URL);
            JTextField url = open(table);
            url.setText("api/");
            url.getActionForKeyStroke(KeyStroke.getKeyStroke("ESCAPE"))
                    .actionPerformed(new ActionEvent(url, ActionEvent.ACTION_PERFORMED, ""));
            assertNull(open(table));
            assertEquals(3, table.getRowCount());
        });
    }

    private static void press(JTextField field, String key) {
        field.getActionForKeyStroke(KeyStroke.getKeyStroke(key))
                .actionPerformed(new ActionEvent(field, ActionEvent.ACTION_PERFORMED, ""));
    }

    @Test
    void twoColumnsFilterTogetherAndEachCanBeClearedAlone() throws Exception {
        onEdt(() -> {
            TrafficTableModel model = new TrafficTableModel();
            JTable table = shown(model);
            clickIcon(table, METHOD);
            JTextField method = open(table);
            method.setText("get");
            assertEquals(2, table.getRowCount());

            press(method, "TAB");
            JTextField url = open(table);
            assertEquals("get", method.getText());
            url.setText("api/");
            assertEquals(1, table.getRowCount());
            assertEquals("GET", table.getValueAt(0, METHOD));
            assertEquals("https://a.example.com/api/users", table.getValueAt(0, URL));

            model.setRows(ROWS);
            assertEquals(1, table.getRowCount());

            press(url, "shift TAB");
            assertSame(method, open(table));
            press(method, "ESCAPE");
            assertEquals(2, table.getRowCount());
        });
    }

    @Test
    void barShowsMatchesAndClearsEveryFilter() throws Exception {
        onEdt(() -> {
            TrafficTableModel model = new TrafficTableModel();
            JTable table = new JTable(model);
            Container page = (Container) HeaderFilters.install(table, new JScrollPane(table));
            page.addNotify();
            table.getTableHeader().setSize(table.getColumnModel().getTotalColumnWidth(), 28);
            model.setRows(ROWS);
            Container bar = (Container) page.getComponent(1);
            assertFalse(bar.isVisible());

            clickIcon(table, METHOD);
            open(table).setText("get");
            clickIcon(table, URL);
            open(table).setText("api/");
            assertTrue(bar.isVisible());
            assertEquals("1 of 3 rows match", ((JLabel) bar.getComponent(0)).getText());

            ((JButton) bar.getComponent(1)).doClick(0);
            assertFalse(bar.isVisible());
            assertNull(open(table));
            assertEquals(3, table.getRowCount());
        });
    }

    private static List<Object> column(JTable table, int view) {
        return java.util.stream.IntStream.range(0, table.getRowCount()).mapToObj(r -> table.getValueAt(r, view)).toList();
    }

    @Test
    void sortWorksBothWaysWithAFilterOnAndSurvivesNewRows() throws Exception {
        onEdt(() -> {
            TrafficTableModel model = new TrafficTableModel();
            JTable table = shown(model);
            click(table, METHOD, 20);
            assertEquals(List.of("GET", "GET", "POST"), column(table, METHOD));
            click(table, METHOD, 20);
            assertEquals(List.of("POST", "GET", "GET"), column(table, METHOD));

            clickIcon(table, URL);
            open(table).setText("api/");
            assertEquals(List.of("POST", "GET"), column(table, METHOD));
            model.setRows(ROWS);
            assertEquals(List.of("POST", "GET"), column(table, METHOD));
            click(table, METHOD, 20);
            assertEquals(List.of("GET", "POST"), column(table, METHOD));
        });
    }

    @Test
    void statusSortsAsANumber() throws Exception {
        onEdt(() -> {
            TrafficTableModel model = new TrafficTableModel();
            JTable table = shown(model);
            model.setRows(java.util.stream.IntStream.of(1000, 404, 99)
                    .mapToObj(s -> new TrafficLog.Entry(Instant.EPOCH, "PROXY", "GET", "https://a.example.com/", s,
                            TrafficLog.Outcome.ACCEPTED, "")).toList());
            click(table, 4, 20);
            assertEquals(List.of("99", "404", "1000"), column(table, 4).stream().map(String::valueOf).toList());
        });
    }

    @Test
    void filterFollowsAMovedColumn() throws Exception {
        onEdt(() -> {
            JTable table = shown(new TrafficTableModel());
            table.moveColumn(URL, 0);
            clickIcon(table, 0);
            open(table).setText("api/");
            assertEquals(2, table.getRowCount());
        });
    }
}
