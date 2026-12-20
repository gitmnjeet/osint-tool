import { useState } from "react";
import { createRoot } from "react-dom/client";
import { Fingerprint } from "lucide-react";
import { CaseReview } from "./CaseReview";
import { samples } from "./sample";
import { verifySample } from "./model";
function Demo() {
  const [index, choose] = useState(0),
    data = samples[index];
  const [notes, setNotes] = useState({});
  const recordNote = (id, text) =>
    setNotes((old) => ({ ...old, [data.ref]: { ...old[data.ref], [id]: text } }));
  return (
    <div className="demo-shell">
      <header className="demo-bar">
        <div className="demo-inner">
          <div className="demo-brand">
            <Fingerprint size={31} />
            TraceSutra<span>Case review</span>
          </div>
          <div className="demo-mode">
            <i />
            Offline demo
          </div>
        </div>
      </header>
      <CaseReview
        notes={notes[data.ref] || {}}
        recordNote={recordNote}
        data={data}
        key={index}
        verify={() => verifySample(data.records)}
        casePicker={
          <select
            className="case-picker"
            aria-label="Select sample case"
            value={index}
            onChange={(e) => choose(+e.target.value)}
          >
            {samples.map((s, i) => (
              <option value={i} key={i}>
                {s.ref} / {i === 0 ? "Scholarship" : "Website check"}
              </option>
            ))}
          </select>
        }
      />
    </div>
  );
}
createRoot(document.getElementById("root")).render(<Demo />);
