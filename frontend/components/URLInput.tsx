interface URLInputProps {
  value: string;
  loading: boolean;
  onChange: (value: string) => void;
  onSubmit: () => void;
}

export default function URLInput({
  value,
  loading,
  onChange,
  onSubmit,
}: URLInputProps) {
  return (
    <form
      className="scan-form"
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit();
      }}
    >
      <label htmlFor="scan-url">Website URL</label>
      <div className="scan-input-row">
        <input
          id="scan-url"
          name="url"
          type="url"
          inputMode="url"
          autoComplete="url"
          placeholder="https://example.com"
          value={value}
          disabled={loading}
          onChange={(event) => onChange(event.target.value)}
          required
        />
        <button type="submit" disabled={loading}>
          {loading ? "Scanning…" : "Scan URL"}
        </button>
      </div>
    </form>
  );
}
