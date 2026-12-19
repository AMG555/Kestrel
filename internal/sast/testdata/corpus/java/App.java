import java.security.MessageDigest;

public class App {
    public String handler(HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        String query = "SELECT * FROM users WHERE name = '" + name + "'";
        Runtime.getRuntime().exec(name);
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return query + digest;
    }
}
