import { useCallback, useEffect, useState } from "react";
import { getFamilies, getInventory, removeEntries, setEntryVersion, toggleFamily } from "./api";
import type { Family, FamilyPage, InventoryItem } from "./types";

/** Sélection de ce qui est surveillé : la grille de familles et l'inventaire réel. */
export function useFamilyPicker(onChange: () => void) {
  const [families, setFamilies] = useState<Family[]>([]);
  const [categories, setCategories] = useState<FamilyPage["categories"]>([]);
  const [items, setItems] = useState<InventoryItem[]>([]);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(async (q: string) => {
    try {
      const [page, inventory] = await Promise.all([getFamilies(q), getInventory()]);
      setFamilies(page.families);
      setCategories(page.categories);
      setItems(inventory.items);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const handle = setTimeout(() => load(query), 200);
    return () => clearTimeout(handle);
  }, [query, load]);

  const run = async (key: string, action: () => Promise<unknown>) => {
    setBusy(key);
    try {
      await action();
      await load(query);
      onChange();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  return {
    families, categories, items, query, setQuery, loading, error, busy, run,
    toggle: (family: Family) => run(family.key, () => toggleFamily(family.key, !family.watched)),
    remove: (entries: string[]) => run(entries[0], () => removeEntries(entries)),
    setVersion: (entry: string, version: string) => run(entry, () => setEntryVersion(entry, version)),
  };
}

export type PickerState = ReturnType<typeof useFamilyPicker>;
