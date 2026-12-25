import org.apache.nifi.controller.AbstractControllerService;
import org.apache.nifi.dbcp.DBCPService;
import org.apache.nifi.processor.exception.ProcessException;

import javax.sql.rowset.CachedRowSet;
import javax.sql.rowset.RowSetMetaDataImpl;
import javax.sql.rowset.RowSetProvider;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

class FakeDatabase extends AbstractControllerService implements DBCPService {
    private final Map<String, Map<String, String>> rows = new HashMap<>();
    final List<String> queries = new ArrayList<>();    // 조회한 기록
    boolean down;    // true면 PostgreSQL이 꺼진 것처럼 오류를 냄

    // 테이블에서 value로 찾으면 row가 나오게 함
    void addRow(String table, String value, Map<String, String> row) {
        rows.put(table + " " + value, row);
    }

    // Enrich가 연결을 달라고 하면 가짜 연결 제공
    @Override
    public Connection getConnection() {
        if (down) throw new ProcessException("PostgreSQL이 꺼짐");
        
        return fake(Connection.class, (proxy, method, args) -> {
            if (method.getName().equals("prepareStatement")) {
                return statement((String) args[0]);
            }
            return defaultValue(method.getReturnType());
        });
    }

    // SQL에서 테이블 이름을, ? 자리에서 찾는 값을 읽어 행을 선택
    private PreparedStatement statement(String sql) {
        String table = sql.replaceAll("(?s).*FROM\\s+(\\S+).*", "$1");
        String[] value = new String[1];
        return fake(PreparedStatement.class, (proxy, method, args) -> {
            if (method.getName().equals("setObject")) {
                value[0] = (String) args[1];
            }
            if (method.getName().equals("executeQuery")) {
                String query = table + " " + value[0];
                queries.add(query);
                return result(rows.get(query));
            }
            return defaultValue(method.getReturnType());
        });
    }

    // 행 하나를 JDBC 조회 결과로 변경
    // 행이 없으면 빈 결과를 반환
    private static ResultSet result(Map<String, String> row) throws SQLException {
        List<String> names = row == null ? List.of("none") : List.copyOf(row.keySet());

        RowSetMetaDataImpl columns = new RowSetMetaDataImpl();
        columns.setColumnCount(names.size());
        for (int i = 1; i <= names.size(); i++) {
            columns.setColumnName(i, names.get(i - 1));
            columns.setColumnLabel(i, names.get(i - 1));
            columns.setColumnType(i, Types.VARCHAR);
        }

        CachedRowSet result = RowSetProvider.newFactory()
                .createCachedRowSet();

        result.setMetaData(columns);

        if (row != null) {
            result.moveToInsertRow();
            for (String name : names) {
                result.updateString(name, row.get(name));
            }
            result.insertRow();
            result.moveToCurrentRow();
        }
        result.beforeFirst();
        return result;
    }

    // 메서드가 불릴 때마다 handler가 대신 답하는 객체를 만듦
    private static <T> T fake(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(
                type.getClassLoader(), new Class<?>[]{type}, handler));
    }

    // 시험에 필요 없는 메서드는 false · 0 · null로 답함
    private static Object defaultValue(Class<?> type) {
        if (type == boolean.class) return false;
        if (type == int.class) return 0;
        return null;
    }
}
