import { useEffect, useState } from "react";
import { hubApi } from "../api/client";
import type { HabitMode, HabitRecord, StoredRecord, TaskData, TaskPriority } from "../types/hub";

interface TasksHabitsPanelProps {
  onError: (msg: string | null) => void;
}

export function TasksHabitsPanel({ onError }: TasksHabitsPanelProps) {
  const [tasks, setTasks] = useState<StoredRecord<TaskData>[]>([]);
  const [habits, setHabits] = useState<HabitRecord[]>([]);
  const [taskTitle, setTaskTitle] = useState("");
  const [taskPriority, setTaskPriority] = useState<TaskPriority>("medium");

  const [habitName, setHabitName] = useState("");
  const [habitMode, setHabitMode] = useState<HabitMode>("build");
  const [habitMotivation, setHabitMotivation] = useState("");

  async function loadAll() {
    try {
      const [t, h] = await Promise.all([hubApi.listTasks(), hubApi.listHabits()]);
      setTasks(t);
      setHabits(h);
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to load tasks & habits");
    }
  }

  useEffect(() => {
    void loadAll();
  }, []);

  async function handleAddTask(e: React.FormEvent) {
    e.preventDefault();
    try {
      onError(null);
      await hubApi.createTask({ title: taskTitle, priority: taskPriority });
      setTaskTitle("");
      await loadAll();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to create task");
    }
  }

  async function toggleTaskDone(task: StoredRecord<TaskData>) {
    try {
      await hubApi.updateTask(task.id, {
        title: task.data.title,
        notes: task.data.notes,
        priority: task.data.priority,
        status: task.data.status === "done" ? "todo" : "done",
      });
      await loadAll();
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to update task");
    }
  }

  async function handleAddHabit(e: React.FormEvent) {
    e.preventDefault();
    try {
      onError(null);
      await hubApi.createHabit({
        name: habitName,
        mode: habitMode,
        motivation: habitMotivation,
      });
      setHabitName("");
      setHabitMotivation("");
      await loadAll();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to create habit");
    }
  }

  return (
    <div className="grid">
      <section className="card">
        <h2>Tasks ({tasks.length})</h2>
        <form className="stack" onSubmit={(e) => void handleAddTask(e)}>
          <input
            type="text"
            placeholder="New task…"
            value={taskTitle}
            onChange={(e) => setTaskTitle(e.target.value)}
            required
          />
          <select
            value={taskPriority}
            onChange={(e) => setTaskPriority(e.target.value as TaskPriority)}
          >
            <option value="low">Low Priority</option>
            <option value="medium">Medium Priority</option>
            <option value="high">High Priority</option>
            <option value="urgent">Urgent</option>
          </select>
          <button type="submit">Add Task</button>
        </form>

        <ul className="list">
          {tasks.map((t) => (
            <li key={t.id} className="row">
              <label className="toggle">
                <input
                  type="checkbox"
                  checked={t.data.status === "done"}
                  onChange={() => void toggleTaskDone(t)}
                />
                <span className={t.data.status === "done" ? "done-text" : ""}>
                  <strong>{t.data.title}</strong> <span className="tag">{t.data.priority}</span>
                </span>
              </label>
              <button
                type="button"
                className="btn-danger"
                onClick={() => void hubApi.deleteTask(t.id).then(loadAll)}
              >
                Trash
              </button>
            </li>
          ))}
        </ul>
      </section>

      <section className="card">
        <h2>Habit Tracker &amp; Habit Remover ({habits.length})</h2>
        <form className="stack" onSubmit={(e) => void handleAddHabit(e)}>
          <input
            type="text"
            placeholder="Habit name (e.g. Morning run or Quit doomscrolling)"
            value={habitName}
            onChange={(e) => setHabitName(e.target.value)}
            required
          />
          <select value={habitMode} onChange={(e) => setHabitMode(e.target.value as HabitMode)}>
            <option value="build">Build Habit (track completions &amp; streak)</option>
            <option value="remove">Remove / Quit Habit (clean streak &amp; craving logs)</option>
          </select>
          <input
            type="text"
            placeholder="Motivation / Why (optional)"
            value={habitMotivation}
            onChange={(e) => setHabitMotivation(e.target.value)}
          />
          <button type="submit">Add Habit</button>
        </form>

        <ul className="list">
          {habits.map((h) => (
            <li key={h.id} className="row column-row">
              <div className="row-top">
                <div>
                  <strong>{h.data.name}</strong>{" "}
                  <span className={`tag ${h.data.mode === "remove" ? "sev-medium" : "sev-info"}`}>
                    {h.data.mode === "remove" ? "QUIT / REMOVE" : "BUILD"}
                  </span>
                </div>
                <button
                  type="button"
                  className="btn-danger"
                  onClick={() => void hubApi.deleteHabit(h.id).then(loadAll)}
                >
                  Trash
                </button>
              </div>
              <div className="meta">
                {h.data.mode === "remove"
                  ? `Clean streak: ${h.progress.current_streak_days}d · Cravings resisted: ${h.progress.cravings_resisted} · Slips: ${h.progress.slips_logged}`
                  : `Streak: ${h.progress.current_streak_days}d · Total completions: ${h.progress.total_completions}`}
              </div>
              {h.data.motivation && <div className="meta">Why: {h.data.motivation}</div>}
              <div className="header-actions">
                {h.data.mode === "build" ? (
                  <button
                    type="button"
                    onClick={() => void hubApi.logHabit(h.id, { kind: "completed" }).then(loadAll)}
                  >
                    + Log Done
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      onClick={() =>
                        void hubApi.logHabit(h.id, { kind: "craving_resisted" }).then(loadAll)
                      }
                    >
                      Resisted Craving
                    </button>
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => void hubApi.logHabit(h.id, { kind: "slip" }).then(loadAll)}
                    >
                      Log Slip (Reset)
                    </button>
                  </>
                )}
              </div>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
