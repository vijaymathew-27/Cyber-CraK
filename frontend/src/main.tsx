import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import App from "./App";
import { ToastProvider } from "./components/ui/Toast";
import { AuthProvider } from "./components/auth/AuthContext";
import { DataModeProvider } from "./context/DataModeContext";
import { EsmProvider } from "./components/esm/EsmContext";
import { SystemTransitionProvider } from "./components/motion/SystemTransitionContext";
import { ThemeProvider } from "./theme/ThemeProvider";
import "./index.css";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <BrowserRouter>
          <ToastProvider>
            <AuthProvider>
              <SystemTransitionProvider>
                <DataModeProvider>
                  <EsmProvider>
                    <App />
                  </EsmProvider>
                </DataModeProvider>
              </SystemTransitionProvider>
            </AuthProvider>
          </ToastProvider>
        </BrowserRouter>
      </ThemeProvider>
    </QueryClientProvider>
  </React.StrictMode>,
);
