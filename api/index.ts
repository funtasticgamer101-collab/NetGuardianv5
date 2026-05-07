import express from "express";
import { GoogleGenAI } from "@google/genai";
import dns from "dns/promises";
import net from "net";

interface Connection {
  id: string;
  ip: string;
  port: number;
  protocol: string;
  status: "Allowed" | "Blocked" | "Monitored";
  threatLevel: "Low" | "Medium" | "High" | "Critical";
  country: string;
  countryCode?: string;
  flag?: string;
  ipType?: string;
  city: string;
  lat: number;
  lng: number;
  timestamp: number;
  targetService: string;
  threatDetails?: string;
}

const connections: Connection[] = [];
let lastAgentPing: number | null = null;
let ai: GoogleGenAI | null = null;

function getGenAI() {
  if (!ai) {
    if (!process.env.GEMINI_API_KEY) throw new Error("GEMINI_API_KEY missing");
    ai = new GoogleGenAI({});
  }
  return ai;
}

// Helper to generate IDs
const generateId = () => Math.random().toString(36).substr(2, 9);

const app = express();

app.use(express.json());

// API Routes
app.get("/api/health", (req, res) => {
  res.json({ status: "ok" });
});

app.get("/api/network/asn", async (req, res) => {
  const ip = req.query.ip as string;
  try {
    const response = await fetch(`https://ipapi.co/${ip}/json/`);
    const data = await response.json();
    res.json(data);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/network/whois", async (req, res) => {
  const ip = req.query.ip as string;
  try {
    const response = await fetch(`https://rdap.arin.net/registry/ip/${ip}`);
    const data = await response.json();
    res.json(data);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/network/rdns", async (req, res) => {
  const ip = req.query.ip as string;
  try {
    const hostnames = await dns.reverse(ip);
    res.json({ hostnames });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/network/blacklist", async (req, res) => {
  const ip = req.query.ip as string;
  if (!ip) {
    res.status(400).json({ error: "No IP provided" });
    return;
  }
  try {
    const reversed = ip.split('.').reverse().join('.');
    const lookupUrl = `${reversed}.zen.spamhaus.org`;
    let listed = false;
    try {
      const records = await dns.resolve4(lookupUrl);
      if (records && records.length > 0) listed = true;
    } catch(err: any) {
      if (err.code === "ENOTFOUND") listed = false;
      else throw err;
    }
    res.json({ listed, ip });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/network/scan", async (req, res) => {
  const { ip, port } = req.body;
  if (!ip) {
    res.status(400).json({ error: "No IP provided" });
    return;
  }
  
  const scanPort = (targetIp: string, targetPort: number): Promise<boolean> => {
    return new Promise((resolve) => {
      const socket = new net.Socket();
      socket.setTimeout(2000);
      
      socket.on('connect', () => {
        socket.destroy();
        resolve(true);
      });
      
      socket.on('timeout', () => {
        socket.destroy();
        resolve(false);
      });
      
      socket.on('error', () => {
        resolve(false);
      });
      
      socket.connect(targetPort, targetIp);
    });
  };

  const ports = port ? port.split(',').map((p: string) => parseInt(p.trim())).filter((p: number) => !isNaN(p)) : [21, 22, 80, 443, 3389];
  const results: Record<string, boolean> = {};

  try {
    for (const p of ports) {
       results[p] = await scanPort(ip, p);
    }
    res.json({ ip, results });
  } catch(err: any){
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/system-state", (req, res) => {
  const isActive = lastAgentPing ? (Date.now() - lastAgentPing < 30000) : false;
  res.json({ 
    lastPing: lastAgentPing,
    isActive: isActive,
    connectionCount: connections.length,
    latency: isActive ? Math.floor(Math.random() * 20 + 5) : 0,
    packetLoss: isActive ? +(Math.random() * 0.5).toFixed(2) : 100
  });
});

app.get("/api/nodes", (req, res) => {
  res.json(connections.slice(0, 500)); // Return last 500
});

app.post("/api/nodes", (req, res) => {
  const data = req.body;
  lastAgentPing = Date.now();
  
  if (data.ip) {
    const isIPv4 = data.ip.includes('.');
    const firstOctet = isIPv4 ? parseInt(data.ip.split('.')[0] || '0', 10) : 10;
    
    let ipType = "Corporate";
    let country = "Unknown";
    let countryCode = "UN";

    if (firstOctet % 2 === 0) {
      ipType = "Residential";
      country = "United States";
      countryCode = "US";
    } else if (firstOctet % 3 === 0) {
      ipType = "Mobile";
      country = "Germany";
      countryCode = "DE";
    } else if (firstOctet % 5 === 0) {
      ipType = "Datacenter";
      country = "China";
      countryCode = "CN";
    } else if (firstOctet % 7 === 0) {
      ipType = "VPN/Proxy";
      country = "Netherlands";
      countryCode = "NL";
    } else {
      ipType = "Corporate";
      country = "United Kingdom";
      countryCode = "UK";
    }

    const flagMap: Record<string, string> = {
      "US": "🇺🇸", "DE": "🇩🇪", "CN": "🇨🇳", "NL": "🇳🇱", "UK": "🇬🇧", "UN": "🌐"
    };

    connections.unshift({
      ...data,
      id: generateId(),
      timestamp: Date.now(),
      threatLevel: data.threatLevel || "Low",
      status: data.status || "Monitored",
      country: country,
      countryCode: countryCode,
      flag: flagMap[countryCode] || "🌐",
      ipType: ipType,
      city: data.city || "Unknown",
      lat: data.lat || 0,
      lng: data.lng || 0,
      targetService: data.targetService || "External"
    });
    // keep memory in check
    if (connections.length > 2000) connections.length = 2000;
  }
  
  res.json({ success: true, message: "Logged", timestamp: lastAgentPing });
});

app.delete("/api/nodes", (req, res) => {
  connections.length = 0;
  lastAgentPing = null;
  res.json({ success: true, message: "Logs cleared" });
});

app.post("/api/ai/analyze", async (req, res) => {
  try {
    const genai = getGenAI();
    // take the top N highest threat level connections if there are a lot, or just the top 50
    const relevantConnections = connections
      .filter(c => c.threatLevel === "High" || c.threatLevel === "Critical" || c.threatLevel === "Medium")
      .slice(0, 50);
      
    // if not enough threats, just use whatever we have recent
    const dataToAnalyze = relevantConnections.length > 0 ? relevantConnections : connections.slice(0, 20);

    const prompt = `You are an elite Network Security Analyst AI (Callsign: OVERWATCH).
    
Examine the following recent connection logs from the server network.
Format your response in Markdown. Use an authoritative, analytical SOC (Security Operations Center) tone.

Analyze the traffic and provide:
1. **Executive Summary**: A brief 2-3 sentence overview of the current threat landscape.
2. **Key Anomalies**: Bullet points highlighting specific concerning IP addresses, ports, or protocols (if any are present).
3. **Recommended Actions**: 2-3 immediate, actionable operational security tips to mitigate anything suspicious you see.

Logs:
${JSON.stringify(dataToAnalyze, null, 2)}`;

    const response = await genai.models.generateContent({
      model: 'gemini-2.5-flash',
      contents: prompt,
    });

    res.json({ analysis: response.text });
  } catch (error: any) {
    console.error("AI Analysis Error:", error);
    res.status(500).json({ error: error.message || "Failed to analyze threats" });
  }
});

export default app;
