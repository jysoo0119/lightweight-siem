package com.siem.agent.webserver;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.io.OutputStream;
import java.io.FileWriter;
import java.net.InetSocketAddress;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Simple HTTP server that logs requests to access.log in Apache Common Log Format.
 * Useful for testing WebLogTailer.
 * 
 * Run: java -cp target/siem-agent-0.0.1-SNAPSHOT-jar-with-dependencies.jar com.siem.agent.webserver.SimpleWebServer
 */
public class SimpleWebServer {
    
    private static final String LOG_FILE = "access.log";
    private static final int PORT = 8000;
    
    static class RequestHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            // Log the request in Apache Common Log Format
            String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss +0800"));
            String clientIp = exchange.getRemoteAddress().getAddress().getHostAddress();
            String requestLine = exchange.getRequestMethod() + " " + exchange.getRequestURI() + " HTTP/1.1";
            String logEntry = String.format("%s - - [%s] \"%s\" 200 1234\n", clientIp, timestamp, requestLine);
            
            // Write to access.log
            try (FileWriter fw = new FileWriter(LOG_FILE, true)) {
                fw.write(logEntry);
                fw.flush();
                System.out.println(logEntry.trim());
            } catch (IOException e) {
                System.err.println("Error writing to log file: " + e.getMessage());
            }
            
            // Send response
            String response = "OK";
            exchange.sendResponseHeaders(200, response.length());
            OutputStream os = exchange.getResponseBody();
            os.write(response.getBytes());
            os.close();
        }
    }
    
    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(PORT), 0);
        server.createContext("/", new RequestHandler());
        server.setExecutor(null);
        
        System.out.println("Starting web server on http://localhost:" + PORT);
        System.out.println("Access logs will be written to: " + LOG_FILE);
        System.out.println("Press Ctrl+C to stop");
        
        server.start();
    }
}
