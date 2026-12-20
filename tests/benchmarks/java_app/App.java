import java.io.*;
import java.sql.*;
import javax.servlet.http.*;

public class App {
    public void handle(HttpServletRequest req, Connection conn, ObjectInputStream ois) throws Exception {
        String id = req.getParameter("id");
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM users WHERE id=" + id);
        String cmd = req.getParameter("cmd");
        Runtime.getRuntime().exec(cmd);
        Object obj = ois.readObject();
    }
}
