package burp;

import javax.swing.*;
import java.awt.*;
import java.io.FileInputStream;
import java.net.URL;
import java.net.MalformedURLException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.Path;
import java.util.List;
import java.util.ArrayList;
import java.util.Map;
import java.util.HashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import org.yaml.snakeyaml.Yaml;

/**
 * Standalone Burp extension that:
 * - Takes a target domain/base URL
 * - Takes a Nuclei templates folder path
 * - Loads Nuclei HTTP templates (http: section)
 * - Scans the domain and creates Burp issues for matched templates
 *
 * No nuclei binary is used; this is a minimal Java engine for HTTP templates
 * supporting basic matchers: status / word / regex.
 *
 * Author tab:
 *   Name: Ahmed Atef
 *   Websites: https://ahmadatef.net/ , https://offset7.com
 *   LinkedIn: https://www.linkedin.com/in/ahmed-pentest
 */
public class BurpExtender implements IBurpExtender, ITab {

    private IBurpExtenderCallbacks callbacks;
    private IExtensionHelpers helpers;

    // Root UI
    private JPanel mainPanel;
    private JTabbedPane tabbedPane;

    // Scanner tab UI
    private JPanel scannerPanel;
    private JTextField domainField;
    private JTextField templatesField;
    private JTextArea logArea;
    private JButton loadButton;
    private JButton scanButton;

    // About tab UI
    private JPanel aboutPanel;

    // Data
    private List<NucleiTemplate> templates = new ArrayList<>();
    private NucleiHttpEngine engine;

    // Simple logger interface to send messages from engine to UI
    interface Logger {
        void log(String msg);
    }

    private Logger uiLogger = new Logger() {
        @Override
        public void log(String msg) {
            BurpExtender.this.log(msg);
        }
    };

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks callbacks) {
        this.callbacks = callbacks;
        this.helpers = callbacks.getHelpers();
        callbacks.setExtensionName("Nuclei HTTP Standalone (Issues)");

        buildUI();
        callbacks.addSuiteTab(this);

        // 10 threads for scanning – tune as needed
        engine = new NucleiHttpEngine(callbacks, uiLogger, 10);

        log("Nuclei HTTP standalone extension loaded.");
        log("Usage:");
        log("  1) Set Domain / Base URL");
        log("  2) Set Nuclei templates folder");
        log("  3) Click 'Load Templates'");
        log("  4) Click 'Scan Domain' (findings and progress will appear here and as Burp issues).");
    }

    /* ===================== ITab ===================== */

    @Override
    public String getTabCaption() {
        return "NucleiHTTP";
    }

    @Override
    public Component getUiComponent() {
        return mainPanel;
    }

    /* ===================== UI ===================== */

    private void buildUI() {
        mainPanel = new JPanel(new BorderLayout());
        tabbedPane = new JTabbedPane();

        buildScannerTab();
        buildAboutTab();

        tabbedPane.addTab("Scanner", scannerPanel);
        tabbedPane.addTab("About", aboutPanel);

        mainPanel.add(tabbedPane, BorderLayout.CENTER);
    }

    private void buildScannerTab() {
        scannerPanel = new JPanel(new BorderLayout());

        JPanel top = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        JLabel domainLabel = new JLabel("Domain / Base URL:");
        domainField = new JTextField("http://testphp.vulnweb.com/");

        JLabel templatesLabel = new JLabel("Nuclei templates folder:");
        templatesField = new JTextField("D:\\\\red team\\\\BurpOllamaAnalyzer\\\\vulnerabilities");

        loadButton = new JButton("Load Templates");
        loadButton.addActionListener(e -> onLoadTemplates());

        scanButton = new JButton("Scan Domain");
        scanButton.addActionListener(e -> onScanDomain());

        int row = 0;

        // Domain row
        gbc.gridy = row;
        gbc.gridx = 0; gbc.weightx = 0;
        top.add(domainLabel, gbc);
        gbc.gridx = 1; gbc.weightx = 1;
        top.add(domainField, gbc);

        // Templates row
        row++;
        gbc.gridy = row;
        gbc.gridx = 0; gbc.weightx = 0;
        top.add(templatesLabel, gbc);
        gbc.gridx = 1; gbc.weightx = 1;
        top.add(templatesField, gbc);

        // Buttons row
        row++;
        gbc.gridy = row;
        gbc.gridx = 0; gbc.weightx = 0;
        top.add(loadButton, gbc);
        gbc.gridx = 1; gbc.weightx = 0;
        top.add(scanButton, gbc);

        logArea = new JTextArea();
        logArea.setEditable(false);
        JScrollPane scroll = new JScrollPane(logArea);

        scannerPanel.add(top, BorderLayout.NORTH);
        scannerPanel.add(scroll, BorderLayout.CENTER);
    }

    private void buildAboutTab() {
        aboutPanel = new JPanel(new BorderLayout());

        JEditorPane aboutText = new JEditorPane();
        aboutText.setContentType("text/html");
        aboutText.setEditable(false);

        String html =
                "<html>" +
                "<body style='font-family: sans-serif;'>" +
                "<h2>Nuclei HTTP Standalone</h2>" +
                "<p>Burp Suite extension that runs Nuclei-style HTTP templates directly inside Burp, " +
                "and reports findings as Burp issues.</p>" +
                "<h3>Author</h3>" +
                "<p><b>Name:</b> Ahmed Atef</p>" +
                "<p><b>Websites:</b><br/>" +
                "<a href='https://ahmadatef.net/'>https://ahmadatef.net/</a><br/>" +
                "<a href='https://offset7.com/'>https://offset7.com/</a></p>" +
                "<p><b>LinkedIn:</b><br/>" +
                "<a href='https://www.linkedin.com/in/ahmed-pentest'>https://www.linkedin.com/in/ahmed-pentest</a></p>" +
                "<p>You can copy/paste the links into your browser if clicking is not supported.</p>" +
                "</body></html>";

        aboutText.setText(html);

        JScrollPane scroll = new JScrollPane(aboutText);
        aboutPanel.add(scroll, BorderLayout.CENTER);
    }

    private void log(String msg) {
        if (logArea != null) {
            logArea.append(msg + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        }
        if (callbacks != null) {
            callbacks.printOutput(msg);
        }
    }

    private void logError(String msg) {
        if (logArea != null) {
            logArea.append("[ERROR] " + msg + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        }
        if (callbacks != null) {
            callbacks.printError(msg);
        }
    }

    /* ===================== Actions ===================== */

    private void onLoadTemplates() {
        String dir = templatesField.getText().trim();
        if (dir.isEmpty()) {
            logError("Templates folder is empty.");
            return;
        }
        log("Loading templates from: " + dir);
        try {
            templates = NucleiTemplateLoader.loadTemplates(dir, callbacks);
            log("Loaded " + templates.size() + " HTTP templates from: " + dir);
            if (templates.isEmpty()) {
                logError("No HTTP templates found. Make sure this folder contains Nuclei HTTP templates (*.yaml / *.yml) with 'http:' section.");
            }
        } catch (Throwable ex) {
            logError("Error loading templates (Throwable): " + ex.toString());
        }
    }

    private void onScanDomain() {
        if (templates == null || templates.isEmpty()) {
            logError("No templates loaded. Load templates first.");
            return;
        }
        String domain = domainField.getText().trim();
        if (domain.isEmpty()) {
            logError("Domain / Base URL is empty.");
            return;
        }
        log("Starting scan for domain: " + domain);

        engine.scanDomain(domain, templates, (t, url, service, resp, statusCode) -> {
            String name = (t.info != null && t.info.name != null && !t.info.name.isEmpty())
                    ? t.info.name
                    : (t.id != null ? t.id : "Nuclei Finding");

            String sevRaw = (t.info != null && t.info.severity != null)
                    ? t.info.severity.toLowerCase()
                    : "info";

            String burpSeverity;
            switch (sevRaw) {
                case "critical":
                case "high":
                    burpSeverity = "High";
                    break;
                case "medium":
                    burpSeverity = "Medium";
                    break;
                case "low":
                    burpSeverity = "Low";
                    break;
                default:
                    burpSeverity = "Information";
            }

            String detailHtml = String.format(
                    "<b>Template ID:</b> %s<br/>" +
                    "<b>Template Name:</b> %s<br/>" +
                    "<b>Nuclei Severity:</b> %s<br/>" +
                    "<b>URL:</b> %s<br/>" +
                    "<b>Status Code:</b> %d",
                    safe(t.id), safe(name), safe(sevRaw), safe(url.toString()), statusCode
            );

            IHttpRequestResponse[] msgs = new IHttpRequestResponse[]{ resp };

            IScanIssue issue = new NucleiIssue(
                    service,
                    url,
                    msgs,
                    name,
                    burpSeverity,
                    "Firm",
                    detailHtml,
                    null
            );

            callbacks.addScanIssue(issue);

            String logText = String.format(
                    "ISSUE: id=%s, name=%s, sev=%s, url=%s, status=%d",
                    safe(t.id), name, sevRaw, url.toString(), statusCode
            );
            log("[FINDING] " + logText);
        });
    }

    private String safe(String s) {
        return s == null ? "" : s;
    }

    /* =====================================================
     *  Nuclei HTTP model + loader + engine + issue
     * ===================================================== */

    static class NucleiTemplate {
        public String id;
        public Info info;
        public List<HttpRequest> http;

        static class Info {
            public String name;
            public String severity;
            public String description;
            public List<String> tags;
        }
    }

    static class HttpRequest {
        public String method;
        public List<String> path;
        public Map<String, String> headers;
        public String body;
        public List<NucleiMatcher> matchers;
    }

    static class NucleiMatcher {
        public String type;
        public List<Integer> status;
        public List<String> words;
        public List<String> regex;
        public String part;
    }

    static class NucleiTemplateLoader {

        @SuppressWarnings("unchecked")
        public static List<NucleiTemplate> loadTemplates(String directory,
                                                         IBurpExtenderCallbacks callbacks) throws Exception {
            List<NucleiTemplate> templates = new ArrayList<>();

            Path dirPath = Paths.get(directory);
            if (!Files.exists(dirPath)) {
                if (callbacks != null) {
                    callbacks.printError("[NucleiTemplateLoader] Directory does not exist: " + directory);
                }
                return templates;
            }
            if (!Files.isDirectory(dirPath)) {
                if (callbacks != null) {
                    callbacks.printError("[NucleiTemplateLoader] Path is not a directory: " + directory);
                }
                return templates;
            }

            try {
                if (callbacks != null) {
                    callbacks.printOutput("[NucleiTemplateLoader] Listing first 10 entries in: " + directory);
                }
                int count = 0;
                for (Path p : java.nio.file.Files.newDirectoryStream(dirPath)) {
                    if (callbacks != null) {
                        callbacks.printOutput("  [ENTRY] " + p.toString());
                    }
                    count++;
                    if (count >= 10) break;
                }
            } catch (Exception e) {
                if (callbacks != null) {
                    callbacks.printError("[NucleiTemplateLoader] Error listing directory entries: " + e);
                }
            }

            Yaml yaml = new Yaml();
            AtomicInteger yamlFiles = new AtomicInteger(0);
            AtomicInteger parsedTemplates = new AtomicInteger(0);

            Files.walk(dirPath)
                    .filter(p -> p.toString().endsWith(".yaml") || p.toString().endsWith(".yml"))
                    .forEach(p -> {
                        yamlFiles.incrementAndGet();
                        try (FileInputStream fis = new FileInputStream(p.toFile())) {
                            if (callbacks != null) {
                                callbacks.printOutput("[NucleiTemplateLoader] Parsing file: " + p.toString());
                            }
                            Object obj = yaml.load(fis);
                            if (!(obj instanceof Map)) {
                                if (callbacks != null) {
                                    callbacks.printOutput("[NucleiTemplateLoader] Skipping non-map YAML: " + p.toString());
                                }
                                return;
                            }
                            Map<String, Object> root = (Map<String, Object>) obj;
                            NucleiTemplate t = parseTemplate(root);
                            if (t != null && t.http != null && !t.http.isEmpty()) {
                                templates.add(t);
                                parsedTemplates.incrementAndGet();
                            } else {
                                if (callbacks != null) {
                                    callbacks.printOutput("[NucleiTemplateLoader] Skipping non-http template: " + p.toString());
                                }
                            }
                        } catch (Throwable e) {
                            if (callbacks != null) {
                                callbacks.printError("[NucleiTemplateLoader] Error in file " + p.toString() + " : " + e.toString());
                            }
                        }
                    });

            if (callbacks != null) {
                callbacks.printOutput("[NucleiTemplateLoader] YAML files found: " + yamlFiles.get());
                callbacks.printOutput("[NucleiTemplateLoader] HTTP templates parsed: " + parsedTemplates.get());
                if (yamlFiles.get() == 0) {
                    callbacks.printError("[NucleiTemplateLoader] No .yaml/.yml files found under: " + directory);
                }
            }

            return templates;
        }

        @SuppressWarnings("unchecked")
        private static NucleiTemplate parseTemplate(Map<String, Object> root) {
            NucleiTemplate tmpl = new NucleiTemplate();

            Object idObj = root.get("id");
            tmpl.id = (idObj != null) ? idObj.toString() : null;

            Object infoObj = root.get("info");
            if (infoObj instanceof Map) {
                Map<String, Object> infoMap = (Map<String, Object>) infoObj;
                NucleiTemplate.Info info = new NucleiTemplate.Info();
                Object nameObj = infoMap.get("name");
                info.name = (nameObj != null) ? nameObj.toString() : null;
                Object sevObj = infoMap.get("severity");
                info.severity = (sevObj != null) ? sevObj.toString() : null;
                Object descObj = infoMap.get("description");
                info.description = (descObj != null) ? descObj.toString() : null;
                Object tagsObj = infoMap.get("tags");
                if (tagsObj instanceof List) {
                    List<String> tags = new ArrayList<>();
                    for (Object t : (List<?>) tagsObj) {
                        if (t != null) tags.add(t.toString());
                    }
                    info.tags = tags;
                }
                tmpl.info = info;
            }

            Object httpObj = root.get("http");
            if (httpObj instanceof List) {
                List<HttpRequest> reqs = new ArrayList<>();
                for (Object o : (List<?>) httpObj) {
                    if (o instanceof Map) {
                        HttpRequest hr = parseHttpRequest((Map<String, Object>) o);
                        if (hr != null) {
                            reqs.add(hr);
                        }
                    }
                }
                if (!reqs.isEmpty()) {
                    tmpl.http = reqs;
                }
            }

            if (tmpl.http == null || tmpl.http.isEmpty()) {
                return null;
            }

            return tmpl;
        }

        @SuppressWarnings("unchecked")
        private static HttpRequest parseHttpRequest(Map<String, Object> hm) {
            HttpRequest hr = new HttpRequest();

            Object methodObj = hm.get("method");
            hr.method = (methodObj != null) ? methodObj.toString() : "GET";

            Object pathObj = hm.get("path");
            List<String> paths = new ArrayList<>();
            if (pathObj instanceof List) {
                for (Object p : (List<?>) pathObj) {
                    if (p != null) paths.add(p.toString());
                }
            } else if (pathObj instanceof String) {
                paths.add(pathObj.toString());
            }
            hr.path = paths;

            Object headersObj = hm.get("headers");
            if (headersObj instanceof Map) {
                Map<String, String> headers = new HashMap<>();
                for (Map.Entry<?, ?> e : ((Map<?, ?>) headersObj).entrySet()) {
                    if (e.getKey() != null && e.getValue() != null) {
                        headers.put(e.getKey().toString(), e.getValue().toString());
                    }
                }
                hr.headers = headers;
            }

            Object bodyObj = hm.get("body");
            if (bodyObj == null) {
                bodyObj = hm.get("raw");
            }
            if (bodyObj != null) {
                hr.body = bodyObj.toString();
            }

            Object matchersObj = hm.get("matchers");
            if (matchersObj instanceof List) {
                List<NucleiMatcher> matchers = new ArrayList<>();
                for (Object mo : (List<?>) matchersObj) {
                    if (mo instanceof Map) {
                        NucleiMatcher m = parseMatcher((Map<String, Object>) mo);
                        if (m != null) {
                            matchers.add(m);
                        }
                    }
                }
                if (!matchers.isEmpty()) {
                    hr.matchers = matchers;
                }
            }

            if (hr.path == null || hr.path.isEmpty()) {
                return null;
            }

            return hr;
        }

        @SuppressWarnings("unchecked")
        private static NucleiMatcher parseMatcher(Map<String, Object> mm) {
            Object typeObj = mm.get("type");
            if (typeObj == null) return null;

            NucleiMatcher m = new NucleiMatcher();
            m.type = typeObj.toString();

            Object partObj = mm.get("part");
            if (partObj != null) {
                m.part = partObj.toString();
            }

            if ("status".equalsIgnoreCase(m.type)) {
                Object statusObj = mm.get("status");
                if (statusObj instanceof List) {
                    List<Integer> codes = new ArrayList<>();
                    for (Object s : (List<?>) statusObj) {
                        if (s instanceof Number) {
                            codes.add(((Number) s).intValue());
                        } else if (s != null) {
                            try {
                                codes.add(Integer.parseInt(s.toString()));
                            } catch (NumberFormatException ignored) {}
                        }
                    }
                    m.status = codes;
                }
            } else if ("word".equalsIgnoreCase(m.type)) {
                Object wordsObj = mm.get("words");
                if (wordsObj instanceof List) {
                    List<String> words = new ArrayList<>();
                    for (Object w : (List<?>) wordsObj) {
                        if (w != null) words.add(w.toString());
                    }
                    m.words = words;
                }
            } else if ("regex".equalsIgnoreCase(m.type)) {
                Object regexObj = mm.get("regex");
                if (regexObj instanceof List) {
                    List<String> regex = new ArrayList<>();
                    for (Object r : (List<?>) regexObj) {
                        if (r != null) regex.add(r.toString());
                    }
                    m.regex = regex;
                } else if (regexObj instanceof String) {
                    List<String> regex = new ArrayList<>();
                    regex.add(regexObj.toString());
                    m.regex = regex;
                }
            }

            return m;
        }
    }

    static class NucleiIssue implements IScanIssue {

        private final IHttpService httpService;
        private final URL url;
        private final IHttpRequestResponse[] httpMessages;
        private final String name;
        private final String severity;
        private final String confidence;
        private final String detail;
        private final String remediation;

        public NucleiIssue(IHttpService httpService,
                           URL url,
                           IHttpRequestResponse[] httpMessages,
                           String name,
                           String severity,
                           String confidence,
                           String detail,
                           String remediation) {
            this.httpService = httpService;
            this.url = url;
            this.httpMessages = httpMessages;
            this.name = name;
            this.severity = severity;
            this.confidence = confidence;
            this.detail = detail;
            this.remediation = remediation;
        }

        @Override
        public URL getUrl() {
            return url;
        }

        @Override
        public String getIssueName() {
            return name;
        }

        @Override
        public int getIssueType() {
            return 0;
        }

        @Override
        public String getSeverity() {
            return severity;
        }

        @Override
        public String getConfidence() {
            return confidence;
        }

        @Override
        public String getIssueBackground() {
            return "Finding reported by Nuclei HTTP standalone engine using Nuclei templates.";
        }

        @Override
        public String getRemediationBackground() {
            return remediation;
        }

        @Override
        public String getIssueDetail() {
            return detail;
        }

        @Override
        public String getRemediationDetail() {
            return null;
        }

        @Override
        public IHttpRequestResponse[] getHttpMessages() {
            return httpMessages;
        }

        @Override
        public IHttpService getHttpService() {
            return httpService;
        }
    }

    static class NucleiHttpEngine {

        private final IBurpExtenderCallbacks callbacks;
        private final IExtensionHelpers helpers;
        private final ExecutorService executor;
        private final Logger logger;

        // Burp Collaborator for {{interactsh-url}} equivalent
        private final IBurpCollaboratorClientContext collaborator;
        private final String collaboratorUrl;

        private volatile int totalRequests = 0;
        private final AtomicInteger completedRequests = new AtomicInteger(0);

        interface FindingListener {
            void onFinding(NucleiTemplate t,
                           URL url,
                           IHttpService service,
                           IHttpRequestResponse resp,
                           int statusCode);
        }

        public NucleiHttpEngine(IBurpExtenderCallbacks callbacks, Logger logger, int threads) {
            this.callbacks = callbacks;
            this.helpers = callbacks.getHelpers();
            this.executor = Executors.newFixedThreadPool(threads);
            this.logger = logger;

            IBurpCollaboratorClientContext ctx = null;
            String collab = null;
            try {
                ctx = callbacks.createBurpCollaboratorClientContext();
                if (ctx != null) {
                    collab = ctx.generatePayload(true).toString();
                    callbacks.printOutput("[NucleiHTTP] Burp Collaborator payload generated: " + collab);
                } else {
                    callbacks.printError("[NucleiHTTP] Collaborator context is null (Collaborator not available). {{interactsh-url}} will not be replaced.");
                }
            } catch (Throwable t) {
                callbacks.printError("[NucleiHTTP] Error creating Burp Collaborator context: " + t);
            }
            this.collaborator = ctx;
            this.collaboratorUrl = collab;
        }

        public void scanDomain(String baseUrl,
                               List<NucleiTemplate> templates,
                               FindingListener listener) {
            completedRequests.set(0);
            totalRequests = 0;

            URL base;
            String normalizedBase;
            String baseHost;

            try {
                normalizedBase = normalizeBaseUrl(baseUrl);
                base = new URL(normalizedBase);
                baseHost = base.getHost();
            } catch (Exception e) {
                String err = "[NucleiHttpEngine] Invalid base URL: " + e;
                callbacks.printError(err);
                if (logger != null) logger.log(err);
                return;
            }

            try {
                List<Runnable> tasks = new ArrayList<>();

                for (NucleiTemplate t : templates) {
                    if (t.http == null) continue;

                    for (HttpRequest hr : t.http) {
                        if (hr.path == null) continue;

                        for (String p : hr.path) {
                            if (p == null || p.trim().isEmpty()) {
                                continue;
                            }

                            String resolved = p;

                            // Replace common Nuclei variables
                            resolved = resolved.replace("{{BaseURL}}", normalizedBase);
                            resolved = resolved.replace("{{Hostname}}", baseHost);

                            // Replace interactsh-url with Collaborator payload (if available)
                            if (collaboratorUrl != null) {
                                resolved = resolved.replace("{{interactsh-url}}", collaboratorUrl);
                            }

                            // Strip any remaining {{...}} placeholders
                            resolved = resolved.replaceAll("\\{\\{[^}]+\\}\\}", "");

                            String full;

                            if (resolved.startsWith("http://") || resolved.startsWith("https://")) {
                                full = resolved;
                            } else {
                                if (resolved.startsWith("/")) {
                                    full = normalizedBase + resolved;
                                } else {
                                    full = normalizedBase + "/" + resolved;
                                }
                            }

                            URL target;
                            try {
                                target = new URL(full);
                            } catch (MalformedURLException mue) {
                                String msg = "[NucleiHTTP] Skipping invalid URL from path '" + p + "': " + full + " (" + mue.getMessage() + ")";
                                callbacks.printError(msg);
                                if (logger != null) logger.log(msg);
                                continue;
                            }

                            totalRequests++;

                            tasks.add(() -> {
                                try {
                                    runSingleRequest(t, hr, target, normalizedBase, baseHost, listener);
                                } catch (Exception e) {
                                    callbacks.printError("[NucleiHttpEngine] " + e);
                                } finally {
                                    int done = completedRequests.incrementAndGet();
                                    if (done % 50 == 0 || done == totalRequests) {
                                        String msg = "[NucleiHTTP] Progress: " + done + "/" + totalRequests + " requests completed";
                                        callbacks.printOutput(msg);
                                        if (logger != null) logger.log(msg);
                                    }
                                    if (done == totalRequests) {
                                        String msg = "[NucleiHTTP] Scan finished. Total requests: " + totalRequests;
                                        callbacks.printOutput(msg);
                                        if (logger != null) logger.log(msg);
                                    }
                                }
                            });
                        }
                    }
                }

                if (totalRequests == 0) {
                    String msg = "[NucleiHTTP] No HTTP requests were generated from the loaded templates (check 'path' keys in templates).";
                    callbacks.printOutput(msg);
                    if (logger != null) logger.log(msg);
                    return;
                }

                String queuedMsg = "[NucleiHTTP] Queued " + totalRequests + " HTTP requests for scanning.";
                callbacks.printOutput(queuedMsg);
                if (logger != null) logger.log(queuedMsg);

                for (Runnable r : tasks) {
                    executor.submit(r);
                }

            } catch (Exception e) {
                String err = "[NucleiHttpEngine] Unexpected error while queuing requests: " + e;
                callbacks.printError(err);
                if (logger != null) logger.log(err);
            }
        }

        private String normalizeBaseUrl(String input) throws Exception {
            String s = input.trim();
            if (!s.startsWith("http://") && !s.startsWith("https://")) {
                s = "http://" + s;
            }
            URL u = new URL(s);
            StringBuilder sb = new StringBuilder();
            sb.append(u.getProtocol()).append("://").append(u.getHost());
            if (u.getPort() != -1 &&
                    !((u.getPort() == 80 && "http".equalsIgnoreCase(u.getProtocol())) ||
                      (u.getPort() == 443 && "https".equalsIgnoreCase(u.getProtocol())))) {
                sb.append(":").append(u.getPort());
            }
            return sb.toString();
        }

        private void runSingleRequest(NucleiTemplate t,
                                      HttpRequest hr,
                                      URL url,
                                      String normalizedBase,
                                      String baseHost,
                                      FindingListener listener) throws Exception {

            String method = (hr.method != null && !hr.method.isEmpty()) ? hr.method : "GET";

            String bodyStr = hr.body != null ? hr.body : "";
            bodyStr = bodyStr.replace("{{BaseURL}}", normalizedBase);
            bodyStr = bodyStr.replace("{{Hostname}}", baseHost);
            if (collaboratorUrl != null) {
                bodyStr = bodyStr.replace("{{interactsh-url}}", collaboratorUrl);
            }
            bodyStr = bodyStr.replaceAll("\\{\\{[^}]+\\}\\}", "");

            byte[] bodyBytes = bodyStr.getBytes();

            List<String> headers = new ArrayList<>();
            headers.add(method + " " + url.getFile() + " HTTP/1.1");
            headers.add("Host: " + url.getHost());
            headers.add("Connection: close");

            if (hr.headers != null) {
                for (Map.Entry<String, String> e : hr.headers.entrySet()) {
                    String h = e.getKey() + ": " + e.getValue();
                    h = h.replace("{{Hostname}}", url.getHost());
                    String baseForHeader = url.getProtocol() + "://" + url.getHost() +
                            ((url.getPort() != -1) ? (":" + url.getPort()) : "");
                    h = h.replace("{{BaseURL}}", baseForHeader);
                    if (collaboratorUrl != null) {
                        h = h.replace("{{interactsh-url}}", collaboratorUrl);
                    }
                    h = h.replaceAll("\\{\\{[^}]+\\}\\}", "");
                    headers.add(h);
                }
            }

            byte[] request = helpers.buildHttpMessage(headers, bodyBytes);

            int port = url.getPort();
            if (port == -1) {
                if ("https".equalsIgnoreCase(url.getProtocol())) port = 443;
                else port = 80;
            }

            IHttpService service = helpers.buildHttpService(
                    url.getHost(),
                    port,
                    "https".equalsIgnoreCase(url.getProtocol())
            );

            IHttpRequestResponse resp = callbacks.makeHttpRequest(service, request);
            if (resp == null || resp.getResponse() == null) {
                return;
            }

            IResponseInfo info = helpers.analyzeResponse(resp.getResponse());
            int statusCode = info.getStatusCode();

            // 1) Check matchers
            byte[] respBytes = resp.getResponse();
            int bodyOffset = info.getBodyOffset();
            String body = new String(respBytes, bodyOffset, respBytes.length - bodyOffset);

            if (!matchesAll(hr.matchers, info, body)) {
                return;
            }

            // 2) Apply default status rule:
            //    - If the template has explicit "status" matcher -> respect it (already checked).
            //    - If there is no "status" matcher -> only treat 200–399 as valid issues.
            if (!hasStatusMatcher(hr.matchers)) {
                if (statusCode < 200 || statusCode >= 400) {
                    callbacks.printOutput("[NucleiHTTP] Skipping non-2xx/3xx response without explicit status matcher: " +
                            statusCode + " for URL " + url);
                    return;
                }
            }

            // 3) Now we consider this a valid finding
            listener.onFinding(t, url, service, resp, statusCode);
        }

        private boolean hasStatusMatcher(List<NucleiMatcher> matchers) {
            if (matchers == null) return false;
            for (NucleiMatcher m : matchers) {
                if (m != null && "status".equalsIgnoreCase(m.type)) {
                    return true;
                }
            }
            return false;
        }

        private boolean matchesAll(List<NucleiMatcher> matchers,
                                   IResponseInfo info,
                                   String body) {
            if (matchers == null || matchers.isEmpty()) {
                return false;
            }
            for (NucleiMatcher m : matchers) {
                if (!matches(m, info, body)) return false;
            }
            return true;
        }

        private boolean matches(NucleiMatcher m,
                                IResponseInfo info,
                                String body) {
            if (m == null || m.type == null) return false;

            String type = m.type.toLowerCase();
            switch (type) {
                case "status":
                    if (m.status == null || m.status.isEmpty()) return false;
                    int code = info.getStatusCode();
                    return m.status.contains(code);

                case "word":
                    if (m.words == null || m.words.isEmpty()) return false;
                    String src = getPart(m.part, info, body);
                    for (String w : m.words) {
                        if (!src.contains(w)) return false;
                    }
                    return true;

                case "regex":
                    if (m.regex == null || m.regex.isEmpty()) return false;
                    String src2 = getPart(m.part, info, body);
                    for (String r : m.regex) {
                        if (!src2.matches("(?s).*" + r + ".*")) return false;
                    }
                    return true;

                default:
                    return false;
            }
        }

        private String getPart(String part, IResponseInfo info, String body) {
            if (part == null || part.equalsIgnoreCase("body")) {
                return body;
            } else if (part.equalsIgnoreCase("header")) {
                StringBuilder sb = new StringBuilder();
                for (String h : info.getHeaders()) {
                    sb.append(h).append("\n");
                }
                return sb.toString();
            } else if (part.equalsIgnoreCase("status")) {
                return String.valueOf(info.getStatusCode());
            }
            return body;
        }
    }
}
