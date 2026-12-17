import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { ScanCacheProvider } from "./context/ScanCacheContext";
import "./index.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <ScanCacheProvider>
      <App />
    </ScanCacheProvider>
  </React.StrictMode>
);
