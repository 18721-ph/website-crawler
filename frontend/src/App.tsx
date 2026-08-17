import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { Layout } from "./components/Layout";
import { Dashboard } from "./pages/Dashboard";
import { NewInvestigation } from "./pages/NewInvestigation";
import { InvestigationsList } from "./pages/InvestigationsList";
import { InvestigationReport } from "./pages/InvestigationReport";
import { Ruleset } from "./pages/Ruleset";

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<Dashboard />} />
          <Route path="/investigate" element={<NewInvestigation />} />
          <Route path="/investigations" element={<InvestigationsList />} />
          <Route path="/investigations/:id" element={<InvestigationReport />} />
          {/* history is the same dataset as investigations — one screen, not two */}
          <Route path="/history" element={<Navigate to="/investigations" replace />} />
          <Route path="/ruleset" element={<Ruleset />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
