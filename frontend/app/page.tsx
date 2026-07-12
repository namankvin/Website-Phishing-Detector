"use client";
import {useState} from "react";
export default function Home() {
  const [url, setUrl] = useState("");
  const status = "Safe";
  const score = 0;
  const sslStatus = "Valid";
  return (
    <main>
      <h1>Website Phishing Detector</h1>
      <p>Enter URL:</p>
      <input 
        value={url}
        onChange={(e) => setUrl(e.target.value)}
      /><br/><br/>
      <button onClick={() => console.log(url)}>Scan</button>
      <br/><br/>
      <p>Input URL : {url}</p>
      <p>Status : {status}</p>
      <p>Risk Score : {score} / 100</p>
      <p>Reason : Valid SSL Certificate</p>
      <p>SSL Status : {sslStatus}</p>
    </main>
  );
}