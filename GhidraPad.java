// Shows this program's functions as flow graphs on an iPad on the same Wi-Fi. Names, comments and ink made there go straight into this program.
//@category iPad
//@menupath Tools.Open on the iPad
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;

import com.google.gson.*;
import com.sun.net.httpserver.*;

import ghidra.app.decompiler.*;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.block.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;

public class GhidraPad extends GhidraScript {
	static final String INK = "iPad ink";      // the drawings are kept inside the program, so they're saved and copied with it
	final Gson gson = new Gson();
	final SecureRandom random = new SecureRandom();
	final String code = String.format("%06d", random.nextInt(1000000)), key = Long.toHexString(random.nextLong()) + Long.toHexString(random.nextLong());
	DecompInterface decompiler;
	int wrong = 0;

	interface Work { Object get() throws Exception; }

	@Override
	public void run() throws Exception {
		end(true);      // Ghidra opens one long change for a script. Every edit gets its own instead, so each can be undone and the program can be saved meanwhile
		decompiler = new DecompInterface(); decompiler.openProgram(currentProgram);
		HttpServer server; int port = Integer.parseInt(System.getenv().getOrDefault("GHIDRAPAD_PORT", "8326"));
		try { server = HttpServer.create(new InetSocketAddress(port), 0); } catch (BindException e) { server = HttpServer.create(new InetSocketAddress(0), 0); }
		ExecutorService pool = Executors.newFixedThreadPool(4); server.setExecutor(pool); server.createContext("/", this::answer); server.start();
		for (String a : addresses()) println("on the iPad open http://" + a + ":" + server.getAddress().getPort() + " and type " + code);
		println(isRunningHeadless() ? "type q and Enter here to stop" : "cancel this script to stop");
		try {
			while (!monitor.isCancelled()) { if (isRunningHeadless() && System.in.available() > 0) { int c = System.in.read(); if (c == 'q') break; } Thread.sleep(200); }
		} finally { server.stop(1); pool.shutdownNow(); decompiler.dispose(); start(); }
	}

	List<String> addresses() throws SocketException {
		List<String> out = new ArrayList<>();
		for (NetworkInterface n : Collections.list(NetworkInterface.getNetworkInterfaces())) if (n.isUp() && !n.isLoopback() && !n.getName().matches("(docker|br-|veth|virbr|tun|tailscale|wg).*"))
			for (InetAddress a : Collections.list(n.getInetAddresses())) if (a instanceof Inet4Address) out.add(a.getHostAddress());
		if (out.isEmpty()) out.add("localhost"); return out;
	}

	// ---------- who gets in ----------

	static boolean same(String a, String b) { return a != null && MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8)); }

	void answer(HttpExchange x) throws IOException {
		try {
			String path = x.getRequestURI().getPath(), method = x.getRequestMethod(), host = String.valueOf(x.getRequestHeaders().getFirst("Host"));
			if (!host.matches("((\\d+\\.){3}\\d+|localhost)(:\\d+)?")) { send(x, 403, "text/plain", "no"); return; }      // a website elsewhere can't reach this through a name of its own
			String cookies = String.join(";", x.getRequestHeaders().getOrDefault("Cookie", List.of()));
			boolean known = Arrays.stream(cookies.split("; *")).anyMatch(c -> same(c, "pad=" + key));
			if (!known) { door(x, method.equals("POST") && path.equals("/in")); return; }
			if (method.equals("POST") && !"1".equals(x.getRequestHeaders().getFirst("X-Pad"))) { send(x, 403, "text/plain", "no"); return; }
			if (path.equals("/")) { send(x, 200, "text/html; charset=utf-8", Files.readString(new File(getSourceFile().getParentFile().getAbsolutePath(), "pad.html").toPath())); return; }
			JsonObject in = method.equals("POST") ? gson.fromJson(new String(x.getRequestBody().readNBytes(8_000_000), StandardCharsets.UTF_8), JsonObject.class) : new JsonObject();
			Work work = switch (path) {
				case "/functions" -> this::functions; case "/name" -> () -> name(in); case "/comment" -> () -> comment(in); case "/ink" -> () -> ink(in);
				default -> path.startsWith("/c/") ? () -> c(functionAt(at(path.substring(3)))) : path.startsWith("/function/") ? () -> function(at(path.substring(10))) : null;
			};
			if (work == null) send(x, 404, "text/plain", "not found"); else send(x, 200, "application/json", gson.toJson(work.get()));
		} catch (Exception e) { send(x, 400, "application/json", gson.toJson(Map.of("error", String.valueOf(e.getMessage() == null ? e : e.getMessage())))); }
	}

	void door(HttpExchange x, boolean trying) throws IOException {
		String said = "The code Ghidra shows";
		synchronized (this) {
			if (trying && wrong < 8) {
				String body = new String(x.getRequestBody().readNBytes(100), StandardCharsets.UTF_8);
				if (same(body, "code=" + code)) { x.getResponseHeaders().add("Set-Cookie", "pad=" + key + "; Path=/; HttpOnly; SameSite=Strict"); x.getResponseHeaders().add("Location", "/"); x.sendResponseHeaders(303, -1); x.close(); return; }
				wrong++; said = "That's not it, try again";
			}
			if (wrong >= 8) said = "Too many wrong codes. Start the script again.";
		}
		send(x, 401, "text/html; charset=utf-8", "<!DOCTYPE html><html lang=en><meta name=viewport content='width=device-width'><title>ghidrapad</title><style>body{margin:0;min-height:100vh;display:grid;place-content:center;background:#ece6d9;color:#22201c;font:18px/1.5 system-ui}input{display:block;font:600 40px/1.4 ui-monospace,monospace;letter-spacing:.2em;width:7em;padding:.1em .3em;border:2px solid #22201c;border-radius:8px;background:#fbf8f1;color:inherit}</style><form method=post action=/in><label>" + said + "<input name=code inputmode=numeric autocomplete=off maxlength=6 autofocus oninput='this.value.length==6&&this.form.submit()'></label></form></html>");
	}

	void send(HttpExchange x, int status, String type, String body) throws IOException {
		byte[] b = body.getBytes(StandardCharsets.UTF_8); Headers h = x.getResponseHeaders(); h.set("Content-Type", type); h.set("Cache-Control", "no-store"); h.set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'");
		x.sendResponseHeaders(status, b.length); try (OutputStream o = x.getResponseBody()) { o.write(b); }
	}

	// ---------- what the iPad sees ----------

	Address at(String s) { Address a = currentProgram.getAddressFactory().getAddress(s); if (a == null) throw new IllegalArgumentException("no address " + s); return a; }

	Function functionAt(Address a) { Function f = currentProgram.getFunctionManager().getFunctionContaining(a); if (f == null) throw new IllegalArgumentException("no function at " + a); return f; }

	Object functions() {
		List<Object> out = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) if (!f.isThunk() && !f.isExternal())
			out.add(Map.of("at", f.getEntryPoint().toString(), "name", f.getName(), "size", f.getBody().getNumAddresses(), "ink", currentProgram.getOptions(INK).contains(f.getEntryPoint().toString()), "yours", f.getSymbol().getSource() == SourceType.USER_DEFINED));
		return Map.of("program", currentProgram.getName(), "functions", out);
	}

	static List<Object> links(Set<Function> fs) { return fs.stream().sorted(Comparator.comparing(Function::getName)).limit(60).map(f -> (Object) Map.of("at", f.getEntryPoint().toString(), "name", f.getName(), "code", !f.isExternal() && !f.isThunk())).toList(); }

	Object function(Address where) throws Exception {
		Function f = functionAt(where); Listing listing = currentProgram.getListing(); AddressSetView body = f.getBody(); List<Object> blocks = new ArrayList<>();
		CodeBlockIterator it = new BasicBlockModel(currentProgram).getCodeBlocksContaining(body, monitor);
		while (it.hasNext()) {
			CodeBlock b = it.next(); Address start = b.getFirstStartAddress(); List<Object> lines = new ArrayList<>(), to = new ArrayList<>();
			for (Instruction i : listing.getInstructions(b, true)) {
				Map<String, Object> line = new HashMap<>(Map.of("at", i.getAddress().toString(), "text", CodeUnitFormat.DEFAULT.getRepresentationString(i)));
				if (i.getFlowType().isCall()) for (Address t : i.getFlows()) { Function g = currentProgram.getFunctionManager().getFunctionAt(t); if (g != null) { if (g.isThunk() && g.getThunkedFunction(true) != null && !g.getThunkedFunction(true).isExternal()) g = g.getThunkedFunction(true); line.put("calls", g.getName()); if (!g.isThunk() && !g.isExternal()) line.put("to", g.getEntryPoint().toString()); } }
				lines.add(line);
			}
			CodeBlockReferenceIterator d = b.getDestinations(monitor);
			while (d.hasNext()) { CodeBlockReference r = d.next(); if (body.contains(r.getDestinationAddress()) && !r.getFlowType().isCall()) to.add(Map.of("to", r.getDestinationBlock().getFirstStartAddress().toString(), "kind", r.getFlowType().isFallthrough() ? "fall" : r.getFlowType().isConditional() ? "if" : "jump")); }
			Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(start); String note = listing.getComment(CommentType.PRE, start);
			blocks.add(Map.of("at", start.toString(), "name", s == null || start.equals(f.getEntryPoint()) ? "" : s.getName(), "yours", s != null && s.getSource() == SourceType.USER_DEFINED, "note", note == null ? "" : note, "lines", lines, "out", to));
		}
		Map<String, Object> out = new HashMap<>(Map.of("at", f.getEntryPoint().toString(), "name", f.getName(), "blocks", blocks, "callers", links(f.getCallingFunctions(monitor)), "calls", links(f.getCalledFunctions(monitor))));
		out.put("ink", JsonParser.parseString(currentProgram.getOptions(INK).getString(f.getEntryPoint().toString(), "[]"))); return out;
	}

	synchronized DecompileResults decompile(Function f) { return decompiler.decompileFunction(f, 30, monitor); }

	/** The decompiled lines, as pieces: text, what kind it is, the name to change, and the addresses the line came from. */
	List<Object> c(Function f) {
		DecompileResults r = decompile(f); List<Object> out = new ArrayList<>(); if (r.getCCodeMarkup() == null) return List.of(Map.of("in", 0, "at", List.of(), "parts", List.of(List.of("// " + r.getErrorMessage().strip(), "note"))));
		Set<String> locals = new HashSet<>(); r.getHighFunction().getLocalSymbolMap().getSymbols().forEachRemaining(s -> locals.add(s.getName()));
		for (ClangLine l : DecompilerUtils.toLines(r.getCCodeMarkup())) {
			List<Object> parts = new ArrayList<>(); Set<String> from = new LinkedHashSet<>();
			for (ClangToken t : l.getAllTokens()) {
				if (t.getMinAddress() != null) from.add(t.getMinAddress().toString()); String text = t.getText() == null ? "" : t.getText();
				String kind = t instanceof ClangFuncNameToken ? "func" : t instanceof ClangTypeToken ? "type" : t instanceof ClangCommentToken ? "note" : t instanceof ClangVariableToken ? locals.contains(text) ? "var" : text.matches("[\"'0-9-].*") ? "value" : "" : text.matches("if|else|while|do|for|return|switch|case|break|goto|default|continue") ? "word" : "";
				parts.add(List.of(text, kind));
			}
			out.add(Map.of("in", l.getIndent(), "at", from, "parts", parts));
		}
		return out;
	}

	// ---------- what the iPad changes ----------

	Object change(String what, Callable<Object> work) throws Exception {
		int t = currentProgram.startTransaction(what + " (iPad)"); boolean ok = false;
		try { Object out = work.call(); ok = true; return out; } finally {
			currentProgram.endTransaction(t, ok);
			if (ok && isRunningHeadless() && currentProgram.canSave()) synchronized (this) { currentProgram.save(what, monitor); }      // with a window open, saving stays yours to decide
		}
	}

	static String text(JsonObject in, String k) { if (!in.has(k) || in.get(k).isJsonNull()) throw new IllegalArgumentException("missing " + k); return in.get(k).getAsString(); }

	Object name(JsonObject in) throws Exception {
		String kind = text(in, "kind"), name = text(in, "name").strip(); if (!name.matches("[A-Za-z_][A-Za-z0-9_]{0,99}")) throw new IllegalArgumentException("a name is letters, numbers and _"); Address a = at(text(in, "at"));
		return change("name " + name, () -> {
			switch (kind) {
				case "function" -> { Function f = currentProgram.getFunctionManager().getFunctionAt(a); if (f == null) throw new IllegalArgumentException("no function starts at " + a); f.setName(name, SourceType.USER_DEFINED); }
				case "block" -> { Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(a); if (s != null && s.getSource() == SourceType.USER_DEFINED) s.setName(name, SourceType.USER_DEFINED); else currentProgram.getSymbolTable().createLabel(a, name, SourceType.USER_DEFINED).setPrimary(); }
				case "var" -> {
					String old = text(in, "old"); HighSymbol found = null; Iterator<HighSymbol> all = decompile(functionAt(a)).getHighFunction().getLocalSymbolMap().getSymbols();
					while (all.hasNext()) { HighSymbol s = all.next(); if (s.getName().equals(name)) throw new IllegalArgumentException(name + " is taken in this function"); if (s.getName().equals(old)) found = s; }
					if (found == null) throw new IllegalArgumentException("no variable " + old); HighFunctionDBUtil.updateDBVariable(found, name, null, SourceType.USER_DEFINED);
				}
				default -> throw new IllegalArgumentException("can't name a " + kind);
			}
			return Map.of("name", name);
		});
	}

	Object comment(JsonObject in) throws Exception {
		Address a = at(text(in, "at")); String t = text(in, "text").strip(); return change("comment", () -> { currentProgram.getListing().setComment(a, CommentType.PRE, t.isEmpty() ? null : t); return Map.of("text", t); });
	}

	Object ink(JsonObject in) throws Exception {
		String f = functionAt(at(text(in, "at"))).getEntryPoint().toString(); JsonArray strokes = in.getAsJsonArray("ink");
		return change("ink", () -> { if (strokes.isEmpty()) currentProgram.getOptions(INK).removeOption(f); else currentProgram.getOptions(INK).setString(f, strokes.toString()); return Map.of("strokes", strokes.size()); });
	}
}
