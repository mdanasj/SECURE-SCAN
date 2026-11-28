package com.example.demo;

import java.io.ObjectInputStream;
import java.io.InputStream;

public class SessionManager {

    public Object restoreSession(InputStream input) throws Exception {
        // DEMO: insecure deserialization of untrusted data.
        ObjectInputStream stream = new ObjectInputStream(input);
        Object session = stream.readObject();
        return session;
    }

    public String buildProfileLink(String name) {
        // DEMO: client-side XSS sink in a shared JS snippet (see app.js).
        return "<a href='#'>" + name + "</a>";
    }
}
