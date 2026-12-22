export interface Reference { segmentId: number; quote: string }
export interface Candidate { kind: string; title: string; instructions: string; dueDate: string | null; references: Reference[] }
export interface CandidateOrigin { jobId: number; candidateIndex: number }
